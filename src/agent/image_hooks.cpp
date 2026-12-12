#include "agent_runtime.h"
#include "msys_sandbox_compat/agent_payload.h"
#include <string.h>
#include "msys_sandbox_compat/pe_view.h"
#include <intrin.h>
#ifdef MSYS_SANDBOX_COMPAT_TRACE_LEGACY_PERL_MAP
#include "legacy_perl_map_trace.h"
#endif

using namespace msys_sandbox_compat;

namespace {

constexpr LONG cygheap_observed = 1;
constexpr LONG userheap_conflict_observed = 2;

bool mark_observed(volatile LONG &observed, LONG bit) {
    auto previous = _InterlockedCompareExchange(&observed, 0, 0);
    while (!(previous & bit)) {
        const auto current = _InterlockedCompareExchange(&observed, previous | bit, previous);
        if (current == previous)
            return true;
        previous = current;
    }
    return false;
}

struct SectionBasic {
    PVOID base;
    ULONG attributes;
    LARGE_INTEGER size;
};

struct SectionImageInformation {
    PVOID entry;
    ULONG zero_bits;
    SIZE_T stack_reserve;
    SIZE_T stack_commit;
    ULONG subsystem;
    ULONG subsystem_version;
    ULONG operating_system_version;
    USHORT image_characteristics;
    USHORT dll_characteristics;
    USHORT machine;
    BYTE contains_code;
    BYTE image_flags;
    ULONG loader_flags;
    ULONG file_size;
    ULONG checksum;
};
static_assert(sizeof(SectionImageInformation) == 64);

bool within_zero_bits(ULONG_PTR base, SIZE_T size, ULONG_PTR zero) {
    if (!zero)
        return true;
    // AMD64 counts apply to the low 32 bits; a bitmap specifies leading zeros.
    ULONG_PTR limit;
    if (zero <= 21) {
        limit = (ULONG_PTR{1} << (32 - zero)) - 1;
    } else if (zero >= 32) {
        unsigned long top;
        _BitScanReverse64(&top, zero);
        limit = UINTPTR_MAX >> (63 - top);
    } else {
        return false;
    }
    return size && base <= limit && size - 1 <= limit - base;
}

PVOID preferred_view_base(const NativeApi &api, HANDLE section, PVOID *base, ULONG_PTR zero) {
    PVOID requested = nullptr;
    SIZE_T received = 0;
    if (api.read(current_process(), base, &requested, sizeof(requested), &received) < 0 ||
        received != sizeof(requested) || requested)
        return nullptr;

    SectionBasic basic{};
    if (api.query_section(section, 0, &basic, sizeof(basic), nullptr) < 0 ||
        !(basic.attributes & SEC_IMAGE))
        return nullptr;

    SectionImageInformation flags{};
    if (api.query_section(section, 1, &flags, sizeof(flags), nullptr) < 0 ||
        flags.machine != IMAGE_FILE_MACHINE_AMD64 || !(flags.image_characteristics & IMAGE_FILE_DLL) ||
        (flags.dll_characteristics & IMAGE_DLLCHARACTERISTICS_DYNAMIC_BASE))
        return nullptr;

    PVOID original = nullptr;
    // SectionOriginalBaseInformation identifies the preferred base of this section.
    if (api.query_section(section, section_original_base_information, &original, sizeof(original),
                          nullptr) < 0 ||
        !original || (reinterpret_cast<uintptr_t>(original) & 0xffff) ||
        !within_zero_bits(reinterpret_cast<uintptr_t>(original), basic.size.QuadPart, zero))
        return nullptr;
    return original;
}
} // namespace

bool trace_cygheap_window(AgentState &state, const char *phase, bool log_free, const char *free_phase) {
    constexpr uintptr_t begin = 0x800000000ULL;
    constexpr uintptr_t end = 0xa00000000ULL;
    auto &observed = state.local.diagnostic_observed;
    if (!state.trace || state.local.runtime == RuntimeKind::native ||
        _InterlockedCompareExchange(&state.local.diagnostic_placeholders.active, 0, 0) ||
        (_InterlockedCompareExchange(&observed, 0, 0) & cygheap_observed))
        return false;

    const auto self = current_process();
    const auto pid = [&] {
        PROCESS_BASIC_INFORMATION basic{};
        if (state.api.query_process(self, ProcessBasicInformation, &basic, sizeof(basic), nullptr) < 0)
            return ULONG_PTR{0};
        return static_cast<ULONG_PTR>(basic.UniqueProcessId);
    };
    bool reserved_by_shim = false;
    for (auto address = begin; address < end;) {
        MEMORY_BASIC_INFORMATION info{};
        const auto status = state.api.query_memory(self, reinterpret_cast<void *>(address), 0,
                                                   &info, sizeof(info), nullptr);
        if (status < 0 || !info.RegionSize) {
            agent_log(state, "cygheap snapshot query failed pid", pid());
            agent_log(state, "cygheap snapshot query status", static_cast<ULONG>(status));
            return false;
        }
        auto &reservation = diagnostic_split_windows(state.diagnostic_heap_handoff)
                                ? state.local.diagnostic_windows[1].base : state.local.diagnostic_heap.base;
        const auto held = _InterlockedCompareExchangePointer(&reservation, nullptr, nullptr);
        reserved_by_shim |= held && info.AllocationBase == held;
        if (info.State != MEM_FREE && (!held || info.AllocationBase != held)) {
            if (!mark_observed(observed, cygheap_observed))
                return false;
            agent_log(state, phase, pid());
            agent_log(state, "cygheap snapshot tid",
                      reinterpret_cast<ULONG_PTR>(NtReadCurrentTebPVOID(0x48)));
            agent_log(state, "cygheap snapshot ntdll base", state.ntdll_base);
            agent_log(state, "cygheap occupant region base", reinterpret_cast<uintptr_t>(info.BaseAddress));
            agent_log(state, "cygheap occupant allocation base", reinterpret_cast<uintptr_t>(info.AllocationBase));
            agent_log(state, "cygheap occupant region bytes", info.RegionSize);
            agent_log(state, "cygheap occupant type and state",
                      (static_cast<ULONG_PTR>(info.Type) << 32) | info.State);
            agent_log(state, "cygheap sample current TIB stack base",
                      reinterpret_cast<uintptr_t>(NtReadCurrentTebPVOID(offsetof(NT_TIB, StackBase))));
            agent_log(state, "cygheap sample current TIB stack limit",
                      reinterpret_cast<uintptr_t>(NtReadCurrentTebPVOID(offsetof(NT_TIB, StackLimit))));
            uintptr_t next = reinterpret_cast<uintptr_t>(info.BaseAddress) + info.RegionSize;
            for (unsigned index = 0; index < 3; ++index) {
                MEMORY_BASIC_INFORMATION tail{};
                if (state.api.query_memory(self, reinterpret_cast<void *>(next), 0, &tail, sizeof(tail), nullptr) < 0 ||
                    tail.AllocationBase != info.AllocationBase || !tail.RegionSize)
                    break;
                agent_log(state, "cygheap occupant adjacent base", reinterpret_cast<uintptr_t>(tail.BaseAddress));
                agent_log(state, "cygheap occupant adjacent bytes", tail.RegionSize);
                agent_log(state, "cygheap occupant adjacent protection", tail.Protect);
                next = reinterpret_cast<uintptr_t>(tail.BaseAddress) + tail.RegionSize;
            }

            if (info.Type == MEM_IMAGE || info.Type == MEM_MAPPED) {
                struct MappedName {
                    UNICODE_STRING name;
                    wchar_t storage[320];
                } mapped{};
                const auto queried = state.api.query_memory(self, reinterpret_cast<void *>(address), 2,
                                                             &mapped, sizeof(mapped), nullptr);
                const auto first = reinterpret_cast<uintptr_t>(mapped.name.Buffer);
                const auto buffer = reinterpret_cast<uintptr_t>(&mapped);
                if (queried >= 0 && first >= buffer && first - buffer <= sizeof(mapped) &&
                    mapped.name.Length <= sizeof(mapped) - (first - buffer)) {
                    char filename[96] = "cygheap occupant file ";
                    constexpr size_t prefix = sizeof("cygheap occupant file ") - 1;
                    auto used = prefix;
                    for (unsigned i = 0; i < mapped.name.Length / sizeof(wchar_t); ++i) {
                        const auto c = mapped.name.Buffer[i];
                        if (c == L'\\') {
                            used = prefix;
                        } else if (used + 1 < sizeof(filename)) {
                            filename[used++] = c >= 0x20 && c <= 0x7e ? static_cast<char>(c) : '?';
                        }
                    }
                    filename[used] = 0;
                    agent_log(state, filename, pid());
                }
            }
            return true;
        }
        const auto next = reinterpret_cast<uintptr_t>(info.BaseAddress) + info.RegionSize;
        if (next <= address)
            return false;
        address = next;
    }
    if (log_free)
        agent_log(state, reserved_by_shim && free_phase ? "cygheap held by shim before NtCreateThreadEx pid" :
                         free_phase ? free_phase : "cygheap free before original loader pid", pid());
    return false;
}

namespace {
bool is_self_process(const NativeApi &api, HANDLE process) {
    if (process == current_process())
        return true;
    PROCESS_BASIC_INFORMATION target{};
    PROCESS_BASIC_INFORMATION self{};
    return api.query_process(process, ProcessBasicInformation, &target, sizeof(target), nullptr) >= 0 &&
           api.query_process(current_process(), ProcessBasicInformation, &self, sizeof(self), nullptr) >= 0 &&
           target.UniqueProcessId == self.UniqueProcessId;
}

void report_dll_entry_handoff(AgentState &state) {
    auto &heap = state.local.diagnostic_heap;
    if (!state.trace || state.diagnostic_heap_handoff != DiagnosticHeapHandoff::dll_entry ||
        _InterlockedCompareExchange(&heap.detour_completed, 2, 1) != 1)
        return;
    const auto pid = reinterpret_cast<ULONG_PTR>(NtReadCurrentTebPVOID(0x40));
    agent_log(state, state.local.runtime == RuntimeKind::cygwin
                         ? "dllentry matched cygwin1.dll pid" : "dllentry matched msys-2.0.dll pid", pid);
    if (heap.detour_status >= 0) {
        agent_log(state, "heap-handoff reservation released pid", pid);
    } else {
        agent_log(state, "heap-handoff reservation release failed pid", pid);
        agent_log(state, "heap-handoff reservation release status", static_cast<ULONG>(heap.detour_status));
    }
}

bool trace_self(AgentState &state, HANDLE process) {
    report_dll_entry_handoff(state);
    return state.trace && state.local.runtime != RuntimeKind::native &&
           !(_InterlockedCompareExchange(&state.local.diagnostic_observed, 0, 0) & cygheap_observed) &&
           is_self_process(state.api, process);
}

// The ARM64EC agent only installs this bridge. Its bytes execute in x64 memory
// and use the x64 ntdll export and the existing x64 Detours trampoline.
constexpr BYTE x64_dll_entry_bridge[] = {
    0x83, 0xfa, 0x01,                                         // cmp edx, DLL_PROCESS_ATTACH
    0x0f, 0x85, 0x91, 0x00, 0x00, 0x00,                       // jne resume
    0x4c, 0x8b, 0x15, 0xd0, 0x00, 0x00, 0x00,                 // mov r10, [rip + state]
    0x33, 0xc0,                                               // xor eax, eax
    0x41, 0xbb, 0x01, 0x00, 0x00, 0x00,                       // mov r11d, 1
    0xf0, 0x45, 0x0f, 0xb1, 0x5a, 0x08,                       // lock cmpxchg [r10+8], r11d
    0x75, 0x7a,                                               // jne resume
    0x49, 0x8b, 0x02,                                         // mov rax, [r10]
    0x48, 0x85, 0xc0,                                         // test rax, rax
    0x74, 0x72,                                               // jz resume
    0x48, 0x83, 0xec, 0x58,                                   // sub rsp, 0x58
    0x48, 0x89, 0x44, 0x24, 0x20,                             // mov [rsp+0x20], rax (base)
    0x48, 0xc7, 0x44, 0x24, 0x28, 0x00, 0x00, 0x00, 0x00,     // mov qword ptr [rsp+0x28], 0 (size)
    0x48, 0x89, 0x4c, 0x24, 0x30,                             // mov [rsp+0x30], rcx
    0x48, 0x89, 0x54, 0x24, 0x38,                             // mov [rsp+0x38], rdx
    0x4c, 0x89, 0x44, 0x24, 0x40,                             // mov [rsp+0x40], r8
    0x4c, 0x89, 0x54, 0x24, 0x48,                             // mov [rsp+0x48], r10
    0x48, 0xc7, 0xc1, 0xff, 0xff, 0xff, 0xff,                 // mov rcx, -1 (current process)
    0x48, 0x8d, 0x54, 0x24, 0x20,                             // lea rdx, [rsp+0x20]
    0x4c, 0x8d, 0x44, 0x24, 0x28,                             // lea r8, [rsp+0x28]
    0x41, 0xb9, 0x00, 0x80, 0x00, 0x00,                       // mov r9d, MEM_RELEASE
    0xff, 0x15, 0x7d, 0x00, 0x00, 0x00,                       // call [rip + free_memory]
    0x4c, 0x8b, 0x54, 0x24, 0x48,                             // mov r10, [rsp+0x48]
    0x85, 0xc0,                                               // test eax, eax
    0x78, 0x07,                                               // js record_result
    0x49, 0xc7, 0x02, 0x00, 0x00, 0x00, 0x00,                 // mov qword ptr [r10], 0
    0x41, 0x89, 0x42, 0x0c,                                   // mov [r10+12], eax (record_result)
    0x41, 0xc7, 0x42, 0x10, 0x01, 0x00, 0x00, 0x00,           // mov dword ptr [r10+16], 1
    0x48, 0x8b, 0x4c, 0x24, 0x30,                             // mov rcx, [rsp+0x30]
    0x48, 0x8b, 0x54, 0x24, 0x38,                             // mov rdx, [rsp+0x38]
    0x4c, 0x8b, 0x44, 0x24, 0x40,                             // mov r8, [rsp+0x40]
    0x48, 0x83, 0xc4, 0x58,                                   // add rsp, 0x58
    0xeb, 0x04,                                               // jmp trampoline (resume)
    0x0f, 0x1f, 0x40, 0x00,                                   // alignment
};

struct DllEntryDetour {
    BYTE bridge[sizeof(x64_dll_entry_bridge)];
    BYTE trampoline[hook_trampoline_bytes];
    DiagnosticHeapReservation *state;
    uintptr_t free_memory;
};
static_assert(offsetof(DllEntryDetour, trampoline) == 0xa0);
static_assert(offsetof(DllEntryDetour, state) == 0xe0);
static_assert(offsetof(DllEntryDetour, free_memory) == 0xe8);

NTSTATUS write_entry_detour(AgentState &state, PVOID entry, const BYTE *source,
                            DiagnosticDllEntry &slot) {
    const auto self = current_process();
    const auto &api = state.api;
    const auto target = reinterpret_cast<uintptr_t>(entry);
    const auto stub = allocate_agent_near(api, self, ImageAbi::x64, target, sizeof(DllEntryDetour));
    if (!stub)
        return status_unsuccessful;

    DllEntryDetour detour{};
    detour.state = &state.local.diagnostic_heap;
    detour.free_memory = state.diagnostic_x64_free;
    memcpy(detour.bridge, x64_dll_entry_bridge, sizeof(detour.bridge));
    const HookRequest request{target, stub, stub + offsetof(DllEntryDetour, trampoline),
                              source, hook_source_bytes};
    HookPlan plan{};
    const auto pid = reinterpret_cast<ULONG_PTR>(NtReadCurrentTebPVOID(0x40));
    agent_log(state, "dllentry planning detour pid", pid);
    const auto error = plan_inline_hook(request, plan);
    if (error == HookPlanError::none)
        agent_log(state, "dllentry detour planned pid", pid);
    auto status = status_not_supported;
    if (error == HookPlanError::none) {
        memcpy(detour.trampoline, plan.trampoline, sizeof(detour.trampoline));
        auto *page = reinterpret_cast<void *>(stub);
        SIZE_T size = sizeof(detour), written = 0;
        ULONG previous = 0;
        status = api.write(self, page, &detour, size, &written);
        if (status >= 0 && written != size)
            status = status_unsuccessful;
        if (status >= 0)
            status = api.protect(self, &page, &size, PAGE_EXECUTE_READ, &previous);
        if (status >= 0)
            status = api.flush_code(self, reinterpret_cast<void *>(stub), sizeof(detour));
        if (status >= 0) {
            status = replace_entry(api, self, entry, plan.patch, sizeof(plan.patch));
            if (status >= 0)
                status = api.flush_code(self, entry, sizeof(plan.patch));
            if (status >= 0) {
                slot.address = entry;
                memcpy(slot.patch, plan.patch, sizeof(slot.patch));
            } else if (replace_entry(api, self, entry, source, sizeof(plan.patch)) >= 0) {
                api.flush_code(self, entry, sizeof(plan.patch));
            }
            // Keep the bridge valid even if the patch was written before a protection error.
            return status;
        }
    } else {
        agent_log(state, "dllentry Detours plan rejected", static_cast<ULONG>(error));
    }

    auto *page = reinterpret_cast<void *>(stub);
    SIZE_T size = 0;
    api.free(self, &page, &size, MEM_RELEASE);
    return status;
}

NTSTATUS install_dll_entry_detour(AgentState &state, void *entry) {
    if (!state.diagnostic_x64_free)
        return status_not_supported;
    auto &local = state.local;
    while (_InterlockedCompareExchange(&local.diagnostic_entry_installing, 1, 0))
        YieldProcessor();
    const auto install = [&]() -> NTSTATUS {
        DiagnosticDllEntry *available = nullptr;
        for (auto &slot : local.diagnostic_entries) {
            if (slot.address == entry) {
                available = &slot;
                break;
            }
            if (!slot.address && !available)
                available = &slot;
        }
        if (!available)
            return status_buffer_too_small;
        BYTE source[hook_source_bytes]{};
        SIZE_T received = 0;
        const auto status = state.api.read(current_process(), entry, source, sizeof(source), &received);
        if (status < 0 || received != sizeof(source))
            return status < 0 ? status : status_unsuccessful;
        if (available->address == entry) {
            size_t byte = 0;
            while (byte < sizeof(available->patch) && available->patch[byte] == source[byte])
                ++byte;
            if (byte == sizeof(available->patch))
                return status_success;
        }
        const auto patched = write_entry_detour(state, entry, source, *available);
        if (patched >= 0)
            agent_log(state, "dllentry hook armed pid",
                      reinterpret_cast<ULONG_PTR>(NtReadCurrentTebPVOID(0x40)));
        return patched;
    };
    const auto status = install();
    _InterlockedExchange(&local.diagnostic_entry_installing, 0);
    return status;
}

void arm_runtime_entry(AgentState &state, void *mapped, SIZE_T header_region_size) {
    const auto self = current_process();
    const auto &api = state.api;
    IMAGE_DOS_HEADER dos{};
    IMAGE_NT_HEADERS64 pe{};
    auto *image = static_cast<BYTE *>(mapped);
    if (header_region_size < sizeof(pe) ||
        api.read(self, image, &dos, sizeof(dos), nullptr) < 0 ||
        dos.e_magic != IMAGE_DOS_SIGNATURE || dos.e_lfanew < 0 ||
        static_cast<SIZE_T>(dos.e_lfanew) > header_region_size - sizeof(pe) ||
        api.read(self, image + dos.e_lfanew, &pe, sizeof(pe), nullptr) < 0 ||
        pe.Signature != IMAGE_NT_SIGNATURE || pe.FileHeader.Machine != IMAGE_FILE_MACHINE_AMD64 ||
        !(pe.FileHeader.Characteristics & IMAGE_FILE_DLL) ||
        pe.OptionalHeader.Magic != IMAGE_NT_OPTIONAL_HDR64_MAGIC ||
        !pe.OptionalHeader.AddressOfEntryPoint ||
        pe.OptionalHeader.AddressOfEntryPoint >= pe.OptionalHeader.SizeOfImage) {
        release_diagnostic_heap(state, "dllentry fallback invalid image pid");
        return;
    }

    auto *entry = image + pe.OptionalHeader.AddressOfEntryPoint;
    MEMORY_BASIC_INFORMATION region{};
    constexpr ULONG executable = PAGE_EXECUTE | PAGE_EXECUTE_READ |
                                 PAGE_EXECUTE_READWRITE | PAGE_EXECUTE_WRITECOPY;
    if (api.query_memory(self, entry, 0, &region, sizeof(region), nullptr) < 0 ||
        region.AllocationBase != mapped || !(region.Protect & executable))
        return; // A nonexecutable image view is only a loader probe.
    const auto status = install_dll_entry_detour(state, entry);
    if (status < 0) {
        agent_log(state, "dllentry hook install status", static_cast<ULONG>(status));
        release_diagnostic_heap(state, "dllentry fallback hook unavailable pid");
    }
}

void handle_runtime_map(AgentState &state, HANDLE process, const PVOID *base) {
    if (!_InterlockedCompareExchangePointer(&state.local.diagnostic_heap.base, nullptr, nullptr) ||
        !base || !is_self_process(state.api, process))
        return;

    const auto &api = state.api;
    const auto self = current_process();
    PVOID mapped = nullptr;
    MEMORY_BASIC_INFORMATION region{};
    if (api.read(self, base, &mapped, sizeof(mapped), nullptr) < 0 || !mapped ||
        api.query_memory(self, mapped, 0, &region, sizeof(region), nullptr) < 0 ||
        region.Type != MEM_IMAGE || region.AllocationBase != mapped)
        return;

    constexpr ULONG mapped_filename_information = 2;
    struct MappedName {
        UNICODE_STRING name;
        wchar_t text[1024];
    } path{};
    if (api.query_memory(self, mapped, mapped_filename_information, &path, sizeof(path), nullptr) < 0)
        return;

    const auto start = reinterpret_cast<uintptr_t>(path.name.Buffer);
    const auto first = reinterpret_cast<uintptr_t>(path.text);
    if (start < first || start - first > sizeof(path.text) || start % alignof(wchar_t) ||
        path.name.Length % sizeof(wchar_t) || path.name.Length > sizeof(path.text) - (start - first))
        return;

    const auto chars = path.name.Length / sizeof(wchar_t);
    size_t last = chars;
    while (last && path.name.Buffer[last - 1] != L'\\')
        --last;
    const bool cygwin = state.local.runtime == RuntimeKind::cygwin;
    if (!wide_equal(path.name.Buffer + last, chars - last,
                    cygwin ? L"cygwin1.dll" : L"msys-2.0.dll", cygwin ? 11 : 12))
        return;
    if (state.diagnostic_heap_handoff == DiagnosticHeapHandoff::dll_entry)
        arm_runtime_entry(state, mapped, region.RegionSize);
    else
        release_diagnostic_heap(state, cygwin ? "mapview matched cygwin1.dll pid"
                                              : "mapview matched msys-2.0.dll pid");
}

struct FixedAllocation {
    uintptr_t base;
    SIZE_T size;
    unsigned released;
};

constexpr unsigned placeholder_replaced = 1u << 4;
constexpr unsigned placeholder_released = 1u << 5;

bool placeholder_active(const AgentState &state) {
    return state.diagnostic_heap_handoff == DiagnosticHeapHandoff::placeholder &&
           ReadAcquire(&state.local.diagnostic_placeholders.active) != 0;
}

bool guard_placeholder_handoff(const AgentState &state) {
#ifdef MSYS_SANDBOX_COMPAT_GUARD_PLACEHOLDER_HANDOFF
    return placeholder_active(state);
#else
    (void)state;
    return false;
#endif
}

#ifdef MSYS_SANDBOX_COMPAT_GUARD_PLACEHOLDER_HANDOFF
class AddressStateLock {
  public:
    explicit AddressStateLock(volatile LONG &lock) : lock_(lock) {
        while (_InterlockedCompareExchange(&lock_, 1, 0))
            YieldProcessor();
    }
    ~AddressStateLock() { _InterlockedExchange(&lock_, 0); }

  private:
    volatile LONG &lock_;
};

bool range_has_allocation(const NativeApi &api, DiagnosticAddressRange range, ULONG expected_type) {
    for (auto cursor = range.begin; cursor < range.end;) {
        MEMORY_BASIC_INFORMATION region{};
        if (api.query_memory(current_process(), reinterpret_cast<const void *>(cursor), 0,
                             &region, sizeof(region), nullptr) < 0 ||
            region.Type != expected_type || (region.State != MEM_RESERVE && region.State != MEM_COMMIT) ||
            reinterpret_cast<uintptr_t>(region.AllocationBase) != range.begin)
            return false;
        const auto base = reinterpret_cast<uintptr_t>(region.BaseAddress);
        if (base > cursor || region.RegionSize <= cursor - base || region.RegionSize > UINTPTR_MAX - base)
            return false;
        cursor = base + region.RegionSize;
    }
    return true;
}

bool may_target_local_address_space(const NativeApi &api, HANDLE process) {
    if (process == current_process())
        return true;
    PROCESS_BASIC_INFORMATION target{};
    return api.query_process(process, ProcessBasicInformation, &target, sizeof(target), nullptr) < 0 ||
           target.UniqueProcessId == reinterpret_cast<ULONG_PTR>(NtReadCurrentTebPVOID(0x40));
}
#endif

struct AllocationArguments {
    PVOID *base;
    PSIZE_T size;
    ULONG type;
    ULONG_PTR zero;
    PMEM_EXTENDED_PARAMETER parameters;
    ULONG count;
};

#ifdef MSYS_SANDBOX_COMPAT_GUARD_PLACEHOLDER_HANDOFF
NTSTATUS allocate_away_from_handoff(const NativeApi &api, HANDLE process, const AllocationArguments &args,
                                    ULONG protection, DiagnosticAddressRange avoid) {
    // Preserve the caller's extended parameters. Only narrow where the system may choose a base.
    constexpr ULONG capacity = 8;
    MEM_EXTENDED_PARAMETER parameters[capacity]{};
    if (args.count > capacity || (args.count && (!args.parameters ||
        api.read(current_process(), args.parameters, parameters, args.count * sizeof(*parameters), nullptr) < 0)))
        return status_not_supported;

    MEM_ADDRESS_REQUIREMENTS bounds{};
    ULONG count = args.count;
    ULONG slot = count;
    for (ULONG i = 0; i < count; ++i) {
        if (parameters[i].Type != MemExtendedParameterAddressRequirements)
            continue;
        if (slot != count || !parameters[i].Pointer ||
            api.read(current_process(), parameters[i].Pointer, &bounds, sizeof(bounds), nullptr) < 0)
            return status_not_supported;
        slot = i;
    }
    if (slot == count) {
        if (count == capacity)
            return status_not_supported;
        parameters[count++].Type = MemExtendedParameterAddressRequirements;
    }

    constexpr uintptr_t mask = 0xffff;
    const auto first_above = (avoid.end + mask) & ~mask;
    const auto low = reinterpret_cast<uintptr_t>(bounds.LowestStartingAddress);
    const auto high = reinterpret_cast<uintptr_t>(bounds.HighestEndingAddress);
    if (low < avoid.end && (!high || high >= avoid.begin)) {
        if (!high || high >= first_above)
            bounds.LowestStartingAddress = reinterpret_cast<PVOID>(first_above);
        else if (low < avoid.begin)
            bounds.HighestEndingAddress = reinterpret_cast<PVOID>(avoid.begin - 1);
        else
            return status_not_supported;
    }
    parameters[slot].Pointer = &bounds;
    return api.allocate_ex(process, args.base, args.size, args.type, protection, parameters, count);
}
#endif

class PlaceholderAddressLock {
  public:
    explicit PlaceholderAddressLock(AgentState &state, const char *site, const void *caller)
        : state_(state), site_(site), caller_(caller) {}
    PlaceholderAddressLock(const PlaceholderAddressLock &) = delete;
    PlaceholderAddressLock &operator=(const PlaceholderAddressLock &) = delete;
    ~PlaceholderAddressLock() { release(); }

    bool exclusive() const { return exclusive_; }

    bool nested() {
#ifdef MSYS_SANDBOX_COMPAT_GUARD_PLACEHOLDER_HANDOFF
        return guard_placeholder_handoff(state_) && current_owner();
#else
        return false;
#endif
    }

    void before_fixed_call() const {
        if (exclusive_)
            trace("invoke_fixed_syscall");
    }

    void record_release() {
#ifdef MSYS_SANDBOX_COMPAT_GUARD_PLACEHOLDER_HANDOFF
        auto &gate = address_gate();
        bool wake;
        {
            AddressStateLock state_lock(gate.lock);
            gate.released = true;
            wake = publish_change(gate);
        }
        if (wake)
            state_.api.wake_address_all(&gate.sequence);
#endif
    }

    bool range_occupied() const { return range_occupied_; }

    void acquire_exclusive(DiagnosticAddressRange range, ULONG expected_type) {
#ifdef MSYS_SANDBOX_COMPAT_GUARD_PLACEHOLDER_HANDOFF
        trace("acquire_exclusive", range.begin);
        enter_gate(true, range, expected_type);
        exclusive_ = true;
        register_owner(true);
        owner_.handoff = range.begin;
        trace("acquired_exclusive");
#else
        (void)range;
        (void)expected_type;
#endif
    }

    void acquire_shared(HANDLE process = current_process(), const AllocationArguments *allocation = nullptr) {
#ifdef MSYS_SANDBOX_COMPAT_GUARD_PLACEHOLDER_HANDOFF
        if (!exclusive_ && guard_placeholder_handoff(state_)) {
            // An ARM64EC map can re-enter VM hooks through its synchronous return callback.
            // The outer call keeps its address lock throughout the nested call.
            if (const auto *outer = current_owner()) {
                trace(outer->exclusive ? "borrowed_exclusive" : "borrowed_shared", outer->handoff);
                return;
            }
            if (!may_target_local_address_space(state_.api, process))
                return;
            trace("acquire_shared");
            enter_gate(false, {}, 0, allocation);
            shared_ = true;
            register_owner(false);
            trace("acquired_shared");
        }
#else
        (void)process;
        (void)allocation;
#endif
    }

    bool allocate_if_contended(HANDLE process, const AllocationArguments &args, ULONG protection,
                               NTSTATUS &status) {
        acquire_shared(process, &args);
#ifdef MSYS_SANDBOX_COMPAT_GUARD_PLACEHOLDER_HANDOFF
        if (avoid_.begin) {
            status = allocate_away_from_handoff(state_.api, process, args, protection, avoid_);
            if (status >= 0)
                return true;
            // A caller constraint may leave no suitable space on the selected side.
            // Restore ordinary admission before using the original unmodified request.
            release();
            avoid_ = {};
#ifdef MSYS_SANDBOX_COMPAT_TRACE_LEGACY_PERL_MAP
            agent_log(state_, "constrained allocation status", static_cast<ULONG>(status), true);
            agent_log(state_, "constrained allocation parameter count", args.count, true);
#endif
            acquire_shared(process);
        }
#else
        (void)protection;
        (void)status;
#endif
        return false;
    }

    void release() {
#ifdef MSYS_SANDBOX_COMPAT_GUARD_PLACEHOLDER_HANDOFF
        if (!exclusive_ && !shared_)
            return;
        trace(exclusive_ ? "release_exclusive" : "release_shared");
        unregister_owner();
        auto &gate = address_gate();
        bool wake;
        {
            AddressStateLock state_lock(gate.lock);
            if (exclusive_) {
                range_occupied_ = gate.range_occupied;
                gate.writer = gate.released = gate.range_occupied = false;
                gate.writer_thread = 0;
                gate.expected_type = 0;
                _InterlockedExchange(&gate.bounded_hole, 0);
                gate.writer_site = nullptr;
                gate.writer_caller = nullptr;
                gate.range = {};
                wake = publish_change(gate);
            } else {
                wake = --gate.readers == 0 && publish_change(gate);
            }
        }
        if (wake)
            state_.api.wake_address_all(&gate.sequence);
        trace(exclusive_ ? "released_exclusive" : "released_shared");
        exclusive_ = shared_ = false;
#endif
    }

  private:
#ifdef MSYS_SANDBOX_COMPAT_GUARD_PLACEHOLDER_HANDOFF
    PlaceholderAddressGate &address_gate() { return state_.local.diagnostic_placeholders.address_gate; }

    static bool publish_change(PlaceholderAddressGate &gate) {
        _InterlockedExchange(&gate.sequence, static_cast<LONG>(static_cast<ULONG>(gate.sequence) + 1));
        return gate.waiters != 0;
    }

    static bool allocation_can_proceed(uintptr_t base, SIZE_T size, ULONG type,
                                       DiagnosticAddressRange target) {
        if (!base)
            return false;
        // An explicit commit uses an existing reservation. A NULL input can reserve a new one.
        if (type == MEM_COMMIT)
            return true;
        if ((type != MEM_RESERVE && type != (MEM_RESERVE | MEM_COMMIT)) ||
            !size || size > UINTPTR_MAX - base)
            return false;
        constexpr uintptr_t allocation_mask = 0xffff;
        const auto begin = base & ~allocation_mask;
        // The target is page aligned, so testing the unrounded endpoint is sufficient.
        return base + size <= target.begin || begin >= target.end;
    }

    void enter_gate(bool writer, DiagnosticAddressRange target = {}, ULONG target_type = 0,
                    const AllocationArguments *allocation = nullptr) {
        auto &gate = address_gate();
        bool sampled = !allocation;
        uintptr_t allocation_base = 0;
        SIZE_T allocation_size = 0;
        const ULONG allocation_type = allocation ? allocation->type : 0;
#ifdef MSYS_SANDBOX_COMPAT_TRACE_LEGACY_PERL_MAP
        unsigned timeouts = 0;
#endif
        // Queued writers leave readers unblocked because a reader may need another thread's callback.
        for (;;) {
            DiagnosticAddressRange range{};
            ULONG expected_type = 0;
            ULONGLONG generation = 0;
            LONG sequence = 0;
            {
                AddressStateLock state_lock(gate.lock);
                const bool too_large = gate.writer && !allocation_base && allocation_type == MEM_COMMIT &&
                    allocation_size > gate.range.end - gate.range.begin && ReadAcquire(&gate.bounded_hole);
                const bool safe_allocation = too_large || (gate.writer && allocation_base &&
                    allocation_can_proceed(allocation_base, allocation_size, allocation_type, gate.range));
                // A translation callback can need an anonymous allocation while a different
                // thread is in the release service. Keep the writer's range unavailable to it.
                if (gate.writer && !gate.range_occupied && !safe_allocation &&
                    allocation && !allocation->zero && !allocation_base && allocation_size &&
                    (allocation_type == MEM_COMMIT || allocation_type == MEM_RESERVE ||
                     allocation_type == (MEM_COMMIT | MEM_RESERVE)) && ReadAcquire(&gate.release_syscall))
                    avoid_ = gate.range;
                if (writer ? !gate.writer && !gate.readers :
                             !gate.writer || gate.range_occupied || safe_allocation || avoid_.begin) {
                    if (writer) {
                        gate.writer = true;
                        gate.writer_thread = thread_;
                        gate.writer_site = site_;
                        gate.writer_caller = caller_;
                        gate.range = target;
                        gate.expected_type = target_type;
                        ++gate.generation;
                    } else {
                        ++gate.readers;
                    }
                    return;
                }
                // Read caller-owned arguments outside the bookkeeping lock, only on contention.
                if (sampled) {
                    ++gate.waiters;
                    sequence = gate.sequence;
                    if (!writer && gate.released && gate.expected_type) {
                        range = gate.range;
                        expected_type = gate.expected_type;
                        generation = gate.generation;
                    }
                }
            }

            if (!sampled) {
                sampled = true;
                const auto self = current_process();
                if (!allocation->base || !allocation->size ||
                    allocation->base == reinterpret_cast<const PVOID *>(allocation->size) ||
                    state_.api.read(self, allocation->base, &allocation_base, sizeof(allocation_base), nullptr) < 0 ||
                    state_.api.read(self, allocation->size, &allocation_size, sizeof(allocation_size), nullptr) < 0)
                    allocation_size = allocation_base = 0;
                continue;
            }

            if (range.begin && range_has_allocation(state_.api, range, expected_type)) {
                bool wake = false;
                {
                    AddressStateLock state_lock(gate.lock);
                    // The query ran outside the bookkeeping lock. Never open a later handoff.
                    if (gate.writer && gate.generation == generation && !gate.range_occupied) {
                        gate.range_occupied = true;
                        wake = publish_change(gate);
                    }
                }
                if (wake) {
                    state_.api.wake_address_all(&gate.sequence);
                    trace("range_occupied", range.begin);
                }
            }
            // The kernel can install the VAD without signaling this gate.
            LARGE_INTEGER retry{};
            retry.QuadPart = range.begin ? -10000 : -100000;
#ifdef MSYS_SANDBOX_COMPAT_TRACE_LEGACY_PERL_MAP
            const auto status = state_.api.wait_on_address(&gate.sequence, &sequence, sizeof(sequence), &retry);
            constexpr NTSTATUS status_timeout = 0x102;
            const bool report = status == status_timeout && ++timeouts == 4;
            PlaceholderAddressGate snapshot;
#else
            state_.api.wait_on_address(&gate.sequence, &sequence, sizeof(sequence), &retry);
#endif
            {
                AddressStateLock state_lock(gate.lock);
                --gate.waiters;
#ifdef MSYS_SANDBOX_COMPAT_TRACE_LEGACY_PERL_MAP
                if (report)
                    snapshot = gate;
#endif
            }
#ifdef MSYS_SANDBOX_COMPAT_TRACE_LEGACY_PERL_MAP
            if (report)
                report_handoff_wait(state_, site_, caller_, writer, snapshot, allocation_base,
                                    allocation_size, allocation_type);
#endif
        }
    }

    PlaceholderAddressOwners &owner_bucket() {
        const auto index = (thread_ >> 2) % placeholder_address_owner_buckets;
        return state_.local.diagnostic_placeholders.address_owners[index];
    }

    const PlaceholderAddressOwner *current_owner() {
        auto &bucket = owner_bucket();
        AddressStateLock lock(bucket.lock);
        for (auto *owner = bucket.head; owner; owner = owner->next)
            if (owner->thread == thread_)
                return owner;
        return nullptr;
    }

    void register_owner(bool exclusive) {
        auto &bucket = owner_bucket();
        AddressStateLock lock(bucket.lock);
        owner_ = {bucket.head, thread_, exclusive, 0};
        bucket.head = &owner_;
    }

    void unregister_owner() {
        auto &bucket = owner_bucket();
        AddressStateLock lock(bucket.lock);
        auto **link = &bucket.head;
        while (*link != &owner_)
            link = &(*link)->next;
        *link = owner_.next;
    }
#endif

    void trace(const char *event, uintptr_t handoff = 0) const {
#if defined(MSYS_SANDBOX_COMPAT_TRACE_LEGACY_PERL_WORKERS) && defined(MSYS_SANDBOX_COMPAT_GUARD_PLACEHOLDER_HANDOFF)
        report_handoff_lock(state_, site_, event, caller_, handoff);
#else
        (void)event;
        (void)handoff;
#endif
    }

    AgentState &state_;
    const char *site_;
    const void *caller_;
    bool exclusive_ = false;
    bool range_occupied_ = false;
#ifdef MSYS_SANDBOX_COMPAT_GUARD_PLACEHOLDER_HANDOFF
    bool shared_ = false;
    const ULONG_PTR thread_ = reinterpret_cast<ULONG_PTR>(NtReadCurrentTebPVOID(0x48));
    PlaceholderAddressOwner owner_{};
    DiagnosticAddressRange avoid_{};
#endif
};

bool release_placeholder_for_call(AgentState &state, DiagnosticAddressRange range,
                                  PlaceholderAddressLock &lock, ULONG expected_type,
                                  LegacyPerlMapTrace *trace = nullptr) {
    if (!guard_placeholder_handoff(state))
        return handoff_diagnostic_placeholders(state, range, PlaceholderHandoffStep::split_and_release, trace);
    // Splitting preserves the reservation but uses the same table as release and replacement.
    lock.acquire_shared();
    const bool prepared = handoff_diagnostic_placeholders(state, range, PlaceholderHandoffStep::prepare, trace);
    lock.release();
    if (!prepared)
        return false;

#ifdef MSYS_SANDBOX_COMPAT_TRACE_LEGACY_PERL_MAP
    if (trace)
        trace->exclusive_wait = legacy_map_time(state.api);
#endif
    lock.acquire_exclusive(range, expected_type);
#ifdef MSYS_SANDBOX_COMPAT_TRACE_LEGACY_PERL_MAP
    if (trace)
        trace->exclusive_acquired = legacy_map_time(state.api);
#endif
    if (handoff_diagnostic_placeholders(state, range, PlaceholderHandoffStep::release_prepared, trace)) {
        lock.record_release();
        return true;
    }
    lock.release();
    return false;
}

DiagnosticAddressRange placeholder_request(uintptr_t base, SIZE_T size) {
    constexpr uintptr_t allocation_mask = 0xffff;
    constexpr uintptr_t page_mask = 0xfff;
    if (!base || (base & allocation_mask) || !size ||
        base >= msys_heap_base + msys_heap_extent ||
        size > UINTPTR_MAX - base - page_mask)
        return {};
    const auto end = (base + size + page_mask) & ~page_mask;
    return end > msys_heap_base ? DiagnosticAddressRange{base, end} : DiagnosticAddressRange{};
}

FixedAllocation handoff_placeholder_allocation(AgentState &state, HANDLE process, PVOID *base,
                                               PSIZE_T size, ULONG type, ULONG protection,
                                               bool can_replace, NTSTATUS &status,
                                               PlaceholderAddressLock &lock) {
    if (!(type & MEM_RESERVE) || (type & ~(MEM_RESERVE | MEM_COMMIT)) ||
        !base || !size || base == reinterpret_cast<PVOID *>(size) || lock.nested())
        return {};

    const auto self = current_process();
    uintptr_t address = 0;
    SIZE_T extent = 0;
    if (state.api.read(self, base, &address, sizeof(address), nullptr) < 0 ||
        state.api.read(self, size, &extent, sizeof(extent), nullptr) < 0)
        return {};
    const auto range = placeholder_request(address, extent);
    if (!range.begin || !is_self_process(state.api, process))
        return {};

    if (can_replace && range.end - range.begin == extent) {
        // Obtain admission before the table lock to keep callbacks out of a lock-order cycle.
        lock.acquire_shared();
        const bool replaced = replace_diagnostic_placeholder(state, range, process, base, size, type,
                                                              protection, status);
        lock.release();
        if (replaced)
            return {address, extent, placeholder_replaced};
    }
    if (release_placeholder_for_call(state, range, lock, MEM_PRIVATE))
        return {address, extent, placeholder_released};
    return {};
}

bool owns_split_window(AgentState &state) {
    for (auto &window : state.local.diagnostic_windows)
        if (_InterlockedCompareExchangePointer(&window.base, nullptr, nullptr))
            return true;
    return false;
}

bool handoff_window(AgentState &state, PVOID volatile &reservation, volatile LONG &releasing) {
    // Keep tracing out of the interval between release and the original request.
    if (release_diagnostic_reservation(state, reservation, releasing))
        return true;
    while (_InterlockedCompareExchangePointer(&reservation, nullptr, nullptr) &&
           _InterlockedCompareExchange(&releasing, 0, 0))
        YieldProcessor();
    return false;
}

unsigned handoff_overlapping_windows(AgentState &state, uintptr_t address, SIZE_T size) {
    unsigned released = 0;
    for (size_t index = 0; index < diagnostic_address_range_count; ++index) {
        const auto &range = diagnostic_address_ranges[index];
        if (address >= range.end || address + size <= range.begin)
            continue;
        auto &window = state.local.diagnostic_windows[index];
        if (handoff_window(state, window.base, window.releasing))
            released |= 1u << index;
    }
    return released;
}

FixedAllocation handoff_for_fixed_allocation(AgentState &state, HANDLE process, const PVOID *base,
                                             const SIZE_T *size, ULONG type) {
    const auto mode = state.diagnostic_heap_handoff;
    const bool split = diagnostic_split_windows(mode);
    const bool whole = mode == DiagnosticHeapHandoff::whole_window;
    auto &heap = state.local.diagnostic_heap;
    if ((mode != DiagnosticHeapHandoff::fixed_alloc && !whole && !split) ||
        !(type & (MEM_RESERVE | MEM_COMMIT)) || (type & (MEM_RESET | MEM_RESET_UNDO)) ||
        !base || !size || base == reinterpret_cast<const PVOID *>(size) ||
        !(split ? owns_split_window(state)
                : _InterlockedCompareExchangePointer(&heap.base, nullptr, nullptr) != nullptr))
        return {};

    constexpr auto high = diagnostic_heap_base + diagnostic_heap_extent;
    const auto self = current_process();
    const auto &api = state.api;
    uintptr_t address = 0;
    SIZE_T extent = 0, received = 0;
    if (api.read(self, base, &address, sizeof(address), &received) < 0 || received != sizeof(address) ||
        !address || address >= high ||
        api.read(self, size, &extent, sizeof(extent), &received) < 0 || received != sizeof(extent) ||
        !extent || extent > UINTPTR_MAX - address || !is_self_process(api, process))
        return {};

    if (split)
        return {address, extent, handoff_overlapping_windows(state, address, extent)};
    const auto low = whole ? msys_heap_base : diagnostic_heap_base;
    if (address + extent > low && handoff_window(state, heap.base, heap.releasing))
        return {address, extent, 1u << diagnostic_address_range_count};
    return {};
}

FixedAllocation handoff_for_fixed_view(AgentState &state, HANDLE section, HANDLE process,
                                       const PVOID *base, const LARGE_INTEGER *offset,
                                       const SIZE_T *size, PlaceholderAddressLock &lock,
                                       LegacyPerlMapTrace *trace) {
    const bool placeholder = placeholder_active(state);
    const auto mode = state.diagnostic_heap_handoff;
    const bool whole = mode == DiagnosticHeapHandoff::whole_window;
    auto &heap = state.local.diagnostic_heap;
    const bool holds_window = whole ? _InterlockedCompareExchangePointer(&heap.base, nullptr, nullptr) != nullptr
                                   : mode == DiagnosticHeapHandoff::three_windows && owns_split_window(state);
    // A nested request cannot upgrade an outer reader or open a second hole.
    if ((placeholder && lock.nested()) || (!placeholder && !holds_window) ||
        !base || !size || reinterpret_cast<const void *>(base) == offset ||
        reinterpret_cast<const void *>(base) == size || reinterpret_cast<const void *>(size) == offset)
        return {};

    const auto self = current_process();
    const auto &api = state.api;
    uintptr_t address = 0;
    SIZE_T extent = 0;
    if (api.read(self, base, &address, sizeof(address), nullptr) < 0 ||
        !address || address >= diagnostic_address_ranges[diagnostic_address_range_count - 1].end ||
        api.read(self, size, &extent, sizeof(extent), nullptr) < 0 ||
        !is_self_process(api, process))
        return {};

    SectionBasic section_info{};
    if (!extent) {
        LARGE_INTEGER first{};
        if ((offset && api.read(self, offset, &first, sizeof(first), nullptr) < 0) ||
            first.QuadPart < 0 ||
            api.query_section(section, 0, &section_info, sizeof(section_info), nullptr) < 0 ||
            first.QuadPart >= section_info.size.QuadPart)
            return {};
        // The original service rounds the section offset down to allocation granularity.
        extent = static_cast<SIZE_T>(section_info.size.QuadPart - (first.QuadPart & ~0xffffLL));
    }
    if (extent > UINTPTR_MAX - address)
        return {};
    if (placeholder) {
        const auto range = placeholder_request(address, extent);
        if (!range.begin)
            return {};
        const bool known_section = section_info.attributes || (guard_placeholder_handoff(state) &&
            api.query_section(section, 0, &section_info, sizeof(section_info), nullptr) >= 0);
        ULONG expected_type = 0;
        if (known_section)
            expected_type = (section_info.attributes & SEC_IMAGE) ? MEM_IMAGE : MEM_MAPPED;
        if (release_placeholder_for_call(state, range, lock, expected_type, trace))
            return {address, extent, placeholder_released};
        return {};
    }
    if (whole) {
        if (address + extent > msys_heap_base && handoff_window(state, heap.base, heap.releasing))
            return {address, extent, 1u << diagnostic_address_range_count};
        return {};
    }
    return {address, extent, handoff_overlapping_windows(state, address, extent)};
}

void report_window_handoff(AgentState &state, const FixedAllocation &request,
                           NTSTATUS status, const char *event) {
    if (!request.released)
        return;
    const auto pid = reinterpret_cast<ULONG_PTR>(NtReadCurrentTebPVOID(0x40));
    agent_log(state, event, pid);
    agent_log(state, "heap-handoff reservation released pid", pid);
    agent_log(state, "address handoff caller tid", reinterpret_cast<ULONG_PTR>(NtReadCurrentTebPVOID(0x48)));
    agent_log(state, "address handoff released windows", request.released);
    agent_log(state, "address handoff requested base", request.base);
    agent_log(state, "address handoff requested bytes", request.size);
    agent_log(state, "address handoff request status", static_cast<ULONG>(status));
}


HANDLE find_conflict_stack(AgentState &state, uintptr_t allocation, uintptr_t allocation_end,
                           HANDLE &tid, NT_TIB &stack, LegacyPerlMapTrace *trace = nullptr) {
    const auto &api = state.api;
    if (!api.next_thread || !api.query_thread)
        return nullptr;
    const auto self = current_process();
    HANDLE previous = nullptr;
    for (unsigned count = 0; count < 256; ++count) {
        HANDLE thread = nullptr;
        const auto next = api.next_thread(self, previous, THREAD_QUERY_INFORMATION, 0, 0, &thread);
        if (previous)
            api.close(previous);
        previous = nullptr;
        if (next < 0) {
#ifdef MSYS_SANDBOX_COMPAT_TRACE_LEGACY_PERL_MAP
            if (trace)
                trace->stack_enum_status = next;
#endif
            break;
        }
        previous = thread;

        struct ThreadBasicInformation {
            NTSTATUS exit_status;
            PVOID teb;
            HANDLE process;
            HANDLE thread;
            ULONG_PTR affinity;
            LONG priority;
            LONG base_priority;
        } info{};
        NT_TIB tib{};
        if (api.query_thread(thread, 0, &info, sizeof(info), nullptr) < 0 ||
            api.read(self, info.teb, &tib, sizeof(tib), nullptr) < 0)
            continue;
        const auto top = reinterpret_cast<uintptr_t>(tib.StackBase);
        const auto limit = reinterpret_cast<uintptr_t>(tib.StackLimit);
        if (top != allocation_end || limit < allocation || limit >= top)
            continue;
#ifdef MSYS_SANDBOX_COMPAT_TRACE_LEGACY_PERL_MAP
        if (trace) {
            MEMORY_BASIC_INFORMATION region{};
            if (api.query_memory(self, tib.StackLimit, 0, &region, sizeof(region), nullptr) < 0 ||
                reinterpret_cast<uintptr_t>(region.AllocationBase) != allocation)
                continue;
            trace->stack_teb = reinterpret_cast<uintptr_t>(info.teb);
        }
#else
        (void)trace;
#endif
        tid = info.thread;
        stack = tib;
        return thread;
    }
    if (previous)
        api.close(previous);
    return nullptr;
}

void trace_conflict_stack(AgentState &state, uintptr_t allocation, uintptr_t allocation_end) {
    HANDLE tid = nullptr;
    NT_TIB stack{};
    const auto thread = find_conflict_stack(state, allocation, allocation_end, tid, stack);
    if (!thread)
        return;
    state.api.close(thread);
    agent_log(state, "fixed allocation conflict stack tid", reinterpret_cast<ULONG_PTR>(tid), true);
    agent_log(state, "fixed allocation conflict stack base", reinterpret_cast<ULONG_PTR>(stack.StackBase), true);
    agent_log(state, "fixed allocation conflict stack limit", reinterpret_cast<ULONG_PTR>(stack.StackLimit), true);
}

void trace_conflict_file(AgentState &state, uintptr_t address, ULONG_PTR pid) {
    struct MappedName {
        UNICODE_STRING name;
        wchar_t text[640];
    } path{};
    const auto status = state.api.query_memory(current_process(), reinterpret_cast<void *>(address),
                                               2, &path, sizeof(path), nullptr);
    const auto start = reinterpret_cast<uintptr_t>(path.name.Buffer);
    const auto first = reinterpret_cast<uintptr_t>(path.text);
    if (status < 0 || start < first || start - first > sizeof(path.text) ||
        start % alignof(wchar_t) || path.name.Length % sizeof(wchar_t) ||
        path.name.Length > sizeof(path.text) - (start - first))
        return;
    char event[104] = "fixed allocation conflict occupant file ";
    constexpr auto prefix = sizeof("fixed allocation conflict occupant file ") - 1;
    size_t used = prefix;
    for (size_t i = 0; i < path.name.Length / sizeof(wchar_t); ++i) {
        const auto c = path.name.Buffer[i];
        if (c == L'\\')
            used = prefix;
        else if (used + 1 < sizeof(event))
            event[used++] = c >= 0x20 && c <= 0x7e ? static_cast<char>(c) : '?';
    }
    event[used] = 0;
    agent_log(state, event, pid, true);
}

void trace_failed_fixed_reservation(AgentState &state, HANDLE process, const PVOID *base,
                                  const SIZE_T *size, ULONG type, NTSTATUS status, const void *caller,
                                  const char *api_name) {
    constexpr NTSTATUS conflicting_addresses = static_cast<NTSTATUS>(0xc0000018);
    constexpr uintptr_t low = 0x200000000ULL, high = 0x800000000ULL;
    const auto handoff = state.diagnostic_heap_handoff;
    if (status != conflicting_addresses || !(type & MEM_RESERVE) || !base || !size)
        return;
    const bool trace_dll = handoff == DiagnosticHeapHandoff::fixed_alloc ||
                           handoff == DiagnosticHeapHandoff::whole_window ||
                           handoff == DiagnosticHeapHandoff::dll_entry ||
                           handoff == DiagnosticHeapHandoff::placeholder || diagnostic_split_windows(handoff);
#ifdef MSYS_SANDBOX_COMPAT_CREATE_LOADER
    constexpr bool trace_cygheap = true;
#else
    constexpr bool trace_cygheap = false;
#endif
    auto &observed = state.local.diagnostic_observed;
    if (!trace_dll && !trace_cygheap &&
        (_InterlockedCompareExchange(&observed, 0, 0) & userheap_conflict_observed))
        return;

    const auto &api = state.api;
    const auto self = current_process();
    uintptr_t address = 0;
    SIZE_T extent = 0;
    constexpr auto userheap_start = diagnostic_address_ranges[2].begin;
    if (api.read(self, base, &address, sizeof(address), nullptr) < 0 ||
        (address != userheap_start && !(trace_dll && address >= low && address < high) &&
         !(trace_cygheap && address >= 0x800000000ULL && address < 0xa00000000ULL)) ||
        api.read(self, size, &extent, sizeof(extent), nullptr) < 0 || !extent || extent > UINTPTR_MAX - address ||
        !is_self_process(api, process))
        return;

    if (address == userheap_start && !mark_observed(observed, userheap_conflict_observed))
        return;

    const auto pid = reinterpret_cast<ULONG_PTR>(NtReadCurrentTebPVOID(0x40));
    agent_log(state, api_name, pid, true);
    agent_log(state, "fixed allocation conflict pid", pid, true);
    agent_log(state, "fixed allocation conflict status", static_cast<ULONG>(status), true);
    agent_log(state, "fixed allocation conflict caller", reinterpret_cast<ULONG_PTR>(caller), true);
    agent_log(state, "fixed allocation conflict requested base", address, true);
    agent_log(state, "fixed allocation conflict requested bytes", extent, true);
    const auto end = address + extent;
    for (auto at = address; at < end;) {
        MEMORY_BASIC_INFORMATION region{};
        if (api.query_memory(self, reinterpret_cast<void *>(at), 0, &region, sizeof(region), nullptr) < 0)
            return;
        const auto region_end = reinterpret_cast<uintptr_t>(region.BaseAddress) + region.RegionSize;
        if (region_end <= at)
            return;
        if (region.State == MEM_FREE) {
            at = region_end;
            continue;
        }
        const auto allocation = reinterpret_cast<uintptr_t>(region.AllocationBase);
        agent_log(state, "fixed allocation conflict occupied address", at, true);
        agent_log(state, "fixed allocation conflict allocation base", allocation, true);
        agent_log(state, "fixed allocation conflict type and state",
                  (static_cast<ULONG_PTR>(region.Type) << 32) | region.State, true);
        if (region.Type == MEM_IMAGE || region.Type == MEM_MAPPED) {
            trace_conflict_file(state, at, pid);
        } else if (region.Type == MEM_PRIVATE && allocation) {
            auto allocation_end = region_end;
            for (unsigned index = 0; index < 8; ++index) {
                MEMORY_BASIC_INFORMATION next{};
                if (region.Protect & PAGE_GUARD)
                    agent_log(state, "fixed allocation conflict guard page",
                              reinterpret_cast<uintptr_t>(region.BaseAddress), true);
                if (api.query_memory(self, reinterpret_cast<void *>(allocation_end), 0, &next,
                                     sizeof(next), nullptr) < 0 ||
                    next.AllocationBase != reinterpret_cast<void *>(allocation) || !next.RegionSize)
                    break;
                region = next;
                allocation_end += next.RegionSize;
            }
            agent_log(state, "fixed allocation conflict allocation end", allocation_end, true);
            trace_conflict_stack(state, allocation, allocation_end);
        }
        return;
    }
}

void trace_call_result(AgentState &state, const void *caller, NTSTATUS status, const void *output) {
    agent_log(state, "cygheap snapshot syscall caller", reinterpret_cast<ULONG_PTR>(caller));
    agent_log(state, "cygheap snapshot syscall status", static_cast<ULONG>(status));
    ULONG_PTR value = 0;
    if (status >= 0 && output &&
        state.api.read(current_process(), output, &value, sizeof(value), nullptr) >= 0)
        agent_log(state, "cygheap snapshot syscall output", value);
}

void trace_thread_image(AgentState &state, uintptr_t address, bool caller) {
    MEMORY_BASIC_INFORMATION region{};
    if (state.api.query_memory(current_process(), reinterpret_cast<void *>(address), 0,
                               &region, sizeof(region), nullptr) < 0 ||
        region.Type != MEM_IMAGE || !region.AllocationBase)
        return;
    const auto base = reinterpret_cast<uintptr_t>(region.AllocationBase);
    agent_log(state, caller ? "cygheap NtCreateThreadEx caller image base" :
                             "cygheap new thread entry image base", base);
    agent_log(state, caller ? "cygheap NtCreateThreadEx caller image RVA" :
                             "cygheap new thread entry image RVA", address - base);

    struct MappedName {
        UNICODE_STRING name;
        wchar_t storage[320];
    } mapped{};
    if (state.api.query_memory(current_process(), reinterpret_cast<void *>(address), 2,
                               &mapped, sizeof(mapped), nullptr) < 0)
        return;
    const auto first = reinterpret_cast<uintptr_t>(mapped.storage);
    const auto name = reinterpret_cast<uintptr_t>(mapped.name.Buffer);
    if (name < first || name - first > sizeof(mapped.storage) || name % alignof(wchar_t) ||
        mapped.name.Length % sizeof(wchar_t) ||
        mapped.name.Length > sizeof(mapped.storage) - (name - first))
        return;
    size_t last = mapped.name.Length / sizeof(wchar_t);
    while (last && mapped.name.Buffer[last - 1] != L'\\' && mapped.name.Buffer[last - 1] != L'/')
        --last;
    char event[112] = {};
    const char *prefix = caller ? "cygheap NtCreateThreadEx caller image " :
                                  "cygheap new thread entry image ";
    size_t used = 0;
    while (prefix[used] && used + 1 < sizeof(event)) { event[used] = prefix[used]; ++used; }
    const auto chars = mapped.name.Length / sizeof(wchar_t);
    for (size_t i = last; i < chars && used + 1 < sizeof(event); ++i) {
        const auto c = mapped.name.Buffer[i];
        event[used++] = c >= 0x20 && c <= 0x7e ? static_cast<char>(c) : '?';
    }
    event[used] = 0;
    agent_log(state, event);
}

void trace_created_thread_stack(AgentState &state, HANDLE thread) {
    if (!thread || !state.api.query_thread)
        return;
    struct ThreadBasicInformation {
        NTSTATUS exit_status;
        PVOID teb;
        HANDLE process;
        HANDLE thread;
        ULONG_PTR affinity;
        LONG priority;
        LONG base_priority;
    } info{};
    const auto status = state.api.query_thread(thread, 0, &info, sizeof(info), nullptr);
    agent_log(state, "cygheap new thread basic query status", static_cast<ULONG>(status));
    if (status < 0)
        return;
    agent_log(state, "cygheap new thread tid", reinterpret_cast<ULONG_PTR>(info.thread));
    agent_log(state, "cygheap new thread teb", reinterpret_cast<uintptr_t>(info.teb));
    NT_TIB tib{};
    if (state.api.read(current_process(), info.teb, &tib, sizeof(tib), nullptr) < 0)
        return;
    agent_log(state, "cygheap new thread stack base", reinterpret_cast<uintptr_t>(tib.StackBase));
    agent_log(state, "cygheap new thread stack limit", reinterpret_cast<uintptr_t>(tib.StackLimit));
    const auto top = reinterpret_cast<uintptr_t>(tib.StackBase);
    MEMORY_BASIC_INFORMATION stack{};
    if (top && state.api.query_memory(current_process(), reinterpret_cast<const void *>(top - 1), 0,
                                     &stack, sizeof(stack), nullptr) >= 0)
        agent_log(state, "cygheap new thread stack allocation base", reinterpret_cast<uintptr_t>(stack.AllocationBase));
}
} // namespace

extern "C" __declspec(dllexport) NTSTATUS NTAPI hook_trace_allocate(
    HANDLE process, PVOID *base, ULONG_PTR zero, PSIZE_T size, ULONG type, ULONG protection) {
    auto &state = g_agent_state;
    const auto caller = _ReturnAddress();
    const bool self = trace_self(state, process);
    if (self && trace_cygheap_window(state, "cygheap occupied before NtAllocateVirtualMemory pid"))
        agent_log(state, "cygheap snapshot next syscall caller", reinterpret_cast<ULONG_PTR>(caller));
    NTSTATUS replacement_status = status_unsuccessful;
    PlaceholderAddressLock lock(state, "allocate", caller);
    const auto request = placeholder_active(state)
        ? handoff_placeholder_allocation(state, process, base, size, type, protection, zero == 0,
                                         replacement_status, lock)
        : handoff_for_fixed_allocation(state, process, base, size, type);
    const AllocationArguments allocation{base, size, type, zero, nullptr, 0};
    bool completed = request.released == placeholder_replaced;
    if (!completed && (type & (MEM_RESERVE | MEM_COMMIT)))
        completed = lock.allocate_if_contended(process, allocation, protection, replacement_status);
    const auto status = completed ? replacement_status :
        state.api.allocate(process, base, zero, size, type, protection);
    lock.release();
    report_window_handoff(state, request, status, "alloc matched NtAllocateVirtualMemory pid");
    trace_failed_fixed_reservation(state, process, base, size, type, status, caller,
                                   "NtAllocateVirtualMemory fixed reservation conflict pid");
    if (self && trace_cygheap_window(state, "cygheap occupied after NtAllocateVirtualMemory pid")) {
        trace_call_result(state, caller, status, base);
        agent_log(state, "cygheap snapshot allocation type", type);
    }
    return status;
}

extern "C" __declspec(dllexport) NTSTATUS NTAPI hook_trace_allocate_ex(
    HANDLE process, PVOID *base, PSIZE_T size, ULONG type, ULONG protection,
    PMEM_EXTENDED_PARAMETER parameters, ULONG count) {
    auto &state = g_agent_state;
    const auto caller = _ReturnAddress();
    const bool self = trace_self(state, process);
    if (self && trace_cygheap_window(state, "cygheap occupied before NtAllocateVirtualMemoryEx pid"))
        agent_log(state, "cygheap snapshot next syscall caller", reinterpret_cast<ULONG_PTR>(caller));
    NTSTATUS replacement_status = status_unsuccessful;
    PlaceholderAddressLock lock(state, "allocate_ex", caller);
    const auto request = placeholder_active(state)
        ? handoff_placeholder_allocation(state, process, base, size, type, protection, count == 0,
                                         replacement_status, lock)
        : handoff_for_fixed_allocation(state, process, base, size, type);
    const AllocationArguments allocation{base, size, type, 0, parameters, count};
    bool completed = request.released == placeholder_replaced;
    if (!completed && (type & (MEM_RESERVE | MEM_COMMIT)))
        completed = lock.allocate_if_contended(process, allocation, protection, replacement_status);
    const auto status = completed ? replacement_status :
        state.api.allocate_ex(process, base, size, type, protection, parameters, count);
    lock.release();
    report_window_handoff(state, request, status, "alloc matched NtAllocateVirtualMemoryEx pid");
    trace_failed_fixed_reservation(state, process, base, size, type, status, caller,
                                   "NtAllocateVirtualMemoryEx fixed reservation conflict pid");
    if (self && trace_cygheap_window(state, "cygheap occupied after NtAllocateVirtualMemoryEx pid")) {
        trace_call_result(state, caller, status, base);
        agent_log(state, "cygheap snapshot allocation type", type);
    }
    return status;
}

extern "C" __declspec(dllexport) NTSTATUS NTAPI hook_trace_create_thread(
    PHANDLE thread, ACCESS_MASK access, POBJECT_ATTRIBUTES attributes, HANDLE process,
    PVOID start, PVOID argument, ULONG flags, ULONG_PTR zero, SIZE_T stack, SIZE_T max_stack,
    PVOID parameters) {
    auto &state = g_agent_state;
    const auto caller = _ReturnAddress();
    const bool self = trace_self(state, process);
    const auto mode = state.diagnostic_heap_handoff;
    const bool record_start = self && state.trace && state.local.runtime != RuntimeKind::native &&
        (mode == DiagnosticHeapHandoff::whole_window || mode == DiagnosticHeapHandoff::three_windows) &&
        !(ReadAcquire(&state.local.diagnostic_observed) & cygheap_observed);
    if (self)
        trace_cygheap_window(state, "cygheap occupied before NtCreateThreadEx pid", true,
                             "cygheap free before NtCreateThreadEx pid");
    PlaceholderAddressLock lock(state, "create_thread", caller);
    lock.acquire_shared(process);
    const auto status = state.api.create_thread_ex(thread, access, attributes, process, start,
                                                   argument, flags, zero, stack, max_stack, parameters);
    lock.release();
#ifdef MSYS_SANDBOX_COMPAT_TRACE_LEGACY_PERL_MAP
    if (record_start && mode == DiagnosticHeapHandoff::three_windows && status >= 0)
        report_xtajit_create(state, caller, start);
#endif
    const bool occupied = self && trace_cygheap_window(state, "cygheap occupied after NtCreateThreadEx pid");
    if (occupied || record_start) {
        const auto pid = reinterpret_cast<ULONG_PTR>(NtReadCurrentTebPVOID(0x40));
        agent_log(state, "cygheap NtCreateThreadEx returned pid", pid);
        agent_log(state, "cygheap NtCreateThreadEx caller tid", reinterpret_cast<ULONG_PTR>(NtReadCurrentTebPVOID(0x48)));
        trace_call_result(state, caller, status, thread);
        agent_log(state, "cygheap snapshot new thread entry", reinterpret_cast<ULONG_PTR>(start));
        agent_log(state, "cygheap snapshot new thread requested stack reserve", max_stack);
        trace_thread_image(state, reinterpret_cast<uintptr_t>(caller), true);
        trace_thread_image(state, reinterpret_cast<uintptr_t>(start), false);
        HANDLE created = nullptr;
        if (status >= 0 && thread &&
            state.api.read(current_process(), thread, &created, sizeof(created), nullptr) >= 0)
            trace_created_thread_stack(state, created);
    }
    return status;
}

#ifdef MSYS_SANDBOX_COMPAT_GUARD_PLACEHOLDER_HANDOFF
extern "C" __declspec(dllexport) NTSTATUS NTAPI hook_release_worker_factory_worker(HANDLE factory) {
    auto &state = g_agent_state;
    PlaceholderAddressLock lock(state, "release_worker", _ReturnAddress());
    lock.acquire_shared();
    return state.api.release_worker_factory_worker(factory);
}
#endif

#ifdef MSYS_SANDBOX_COMPAT_TRACE_LEGACY_PERL_MAP
namespace {

void report_legacy_map_with_owner(AgentState &state, LegacyPerlMapTrace &trace) {
    const auto &vad = trace.after_failure;
    if (trace.fixed_status < 0 && vad.status >= 0 && vad.count > 1 &&
        vad.regions[0].Type == MEM_PRIVATE &&
        reinterpret_cast<uintptr_t>(vad.regions[0].AllocationBase) == legacy_perl_base) {
        unsigned i = 1;
        while (i < vad.count && vad.regions[i].AllocationBase == vad.regions[0].AllocationBase)
            ++i;
        if (i < vad.count) {
            trace.occupant_end = reinterpret_cast<uintptr_t>(vad.regions[i].BaseAddress);
            HANDLE tid = nullptr;
            NT_TIB stack{};
            const auto thread = find_conflict_stack(state, legacy_perl_base, trace.occupant_end, tid, stack, &trace);
            if (thread) {
                constexpr ULONG thread_times = 1;
                constexpr ULONG thread_win32_start_address = 9;
                LARGE_INTEGER times[4]{};
                trace.stack_tid = reinterpret_cast<uintptr_t>(tid);
                trace.stack_base = reinterpret_cast<uintptr_t>(stack.StackBase);
                trace.stack_limit = reinterpret_cast<uintptr_t>(stack.StackLimit);
                trace.stack_times_status = state.api.query_thread(thread, thread_times, times, sizeof(times), nullptr);
                if (trace.stack_times_status >= 0)
                    trace.stack_created = times[0].QuadPart;
                trace.stack_start_status = state.api.query_thread(thread, thread_win32_start_address,
                                                                  &trace.stack_start, sizeof(trace.stack_start), nullptr);
                state.api.close(thread);
            }
        }
    }
    report_legacy_perl_map(state, trace);
}

bool observe_legacy_perl_map(const AgentState &state, HANDLE section, HANDLE process, PVOID preferred) {
    if (state.diagnostic_heap_handoff != DiagnosticHeapHandoff::placeholder ||
        state.local.runtime != RuntimeKind::msys ||
        (preferred && reinterpret_cast<uintptr_t>(preferred) != legacy_perl_base) ||
        !is_self_process(state.api, process))
        return false;

    if (preferred)
        return true;

    // Explicit-base calls and calls the placement policy declines can still map this section.
    SectionImageInformation image{};
    if (state.api.query_section(section, 1, &image, sizeof(image), nullptr) < 0 ||
        image.machine != IMAGE_FILE_MACHINE_AMD64 || image.file_size != legacy_perl_file_size)
        return false;

    PVOID original = nullptr;
    return state.api.query_section(section, section_original_base_information, &original,
                                   sizeof(original), nullptr) >= 0 &&
           reinterpret_cast<uintptr_t>(original) == legacy_perl_base;
}

} // namespace
#endif

namespace {

template <typename Map>
NTSTATUS map_view(HANDLE section, HANDLE process, PVOID *base, ULONG_PTR zero, SIZE_T commit,
                  PLARGE_INTEGER offset, PSIZE_T size, ULONG inherit, ULONG allocation,
                  ULONG protection, const void *caller, bool use_placement, bool extended,
                  ULONG extended_count, Map invoke) {
    auto &state = g_agent_state;
    register_unwind();
    observe_startup_faults(state);
    const auto &api = state.api;
#ifndef MSYS_SANDBOX_COMPAT_TRACE_LEGACY_PERL_MAP
    (void)commit;
    (void)inherit;
    (void)allocation;
    (void)protection;
    (void)extended_count;
#endif
    const char *handoff_event = extended ? "map view matched NtMapViewOfSectionEx pid"
                                         : "map view matched NtMapViewOfSection pid";
    const bool self = trace_self(state, process);
    LegacyPerlMapTrace *trace = nullptr;
#ifdef MSYS_SANDBOX_COMPAT_TRACE_LEGACY_PERL_MAP
    LegacyPerlMapTrace sample;
#endif
    const auto map = [&] {
        if (self && trace_cygheap_window(state, "cygheap occupied before NtMapViewOfSection pid"))
            agent_log(state, "cygheap snapshot next syscall caller", reinterpret_cast<ULONG_PTR>(caller));
#ifdef MSYS_SANDBOX_COMPAT_TRACE_LEGACY_PERL_MAP
        uintptr_t low_fixed_base = 0;
        if (self && base && state.diagnostic_heap_handoff == DiagnosticHeapHandoff::three_windows) {
            uintptr_t requested = 0;
            if (api.read(current_process(), base, &requested, sizeof(requested), nullptr) >= 0 &&
                requested >= msys_heap_base && requested < 0x800000000ULL)
                low_fixed_base = requested;
        }
        if (trace && !trace->retried) {
            legacy_map_args(api, trace->input, base, size, offset);
            legacy_map_vad(api, trace->before);
#ifdef MSYS_SANDBOX_COMPAT_LOADER_CENSUS
            trace->threads_before = count_loader_threads(api);
#endif
        }
#endif
        PlaceholderAddressLock lock(state, extended ? "map_ex" : "map", caller);
        const auto request = use_placement
            ? handoff_for_fixed_view(state, section, process, base, offset, size, lock, trace)
            : FixedAllocation{};
#ifdef MSYS_SANDBOX_COMPAT_TRACE_LEGACY_PERL_MAP
        if (trace) {
            if (trace->retried) {
                legacy_map_args(api, trace->retry_input, base, size, offset);
                trace->retry_enter = legacy_map_time(api);
            } else {
                if (!lock.exclusive())
                    legacy_map_vad(api, trace->after_handoff);
                trace->fixed_enter = legacy_map_time(api);
            }
        }
#endif
        lock.acquire_shared(process);
        lock.before_fixed_call();
        const auto status = invoke(api);
        lock.release();
#ifdef MSYS_SANDBOX_COMPAT_TRACE_LEGACY_PERL_MAP
        if (low_fixed_base)
            report_low_fixed_map(state, low_fixed_base, base, status);
        if (trace) {
            const auto returned = legacy_map_time(api);
            if (trace->retried) {
                trace->retry_return = returned;
                trace->retry_status = status;
                legacy_map_args(api, trace->retry_output, base, size, offset);
            } else {
                trace->fixed_return = returned;
#ifdef MSYS_SANDBOX_COMPAT_LOADER_CENSUS
                trace->threads_after = count_loader_threads(api);
#endif
                trace->fixed_status = status;
                trace->image_ready_before_return = lock.range_occupied();
                if (status < 0)
                    legacy_map_vad(api, trace->after_failure);
                legacy_map_args(api, trace->fixed_output, base, size, offset);
            }
        }
#endif
        report_window_handoff(state, request, status, handoff_event);
        if (self && trace_cygheap_window(state, "cygheap occupied after NtMapViewOfSection pid"))
            trace_call_result(state, caller, status, base);
        const auto handoff = state.diagnostic_heap_handoff;
        if (status >= 0 && (handoff == DiagnosticHeapHandoff::map_view ||
                            handoff == DiagnosticHeapHandoff::dll_entry))
            handle_runtime_map(state, process, base);
        return status;
    };
    // Leave aliased in/out arguments to the original call.
    if (!base || (reinterpret_cast<uintptr_t>(base) % alignof(PVOID)) ||
        base == reinterpret_cast<PVOID *>(offset) || base == reinterpret_cast<PVOID *>(size))
        return map();

    const auto preferred = use_placement ? preferred_view_base(api, section, base, zero) : nullptr;
#ifdef MSYS_SANDBOX_COMPAT_TRACE_LEGACY_PERL_MAP
    if (observe_legacy_perl_map(state, section, process, preferred)) {
        sample = {};
        trace = &sample;
        trace->extended = extended;
        trace->extended_count = extended_count;
        trace->section = section;
        trace->process = process;
        trace->caller = caller;
        trace->base_pointer = base;
        trace->size_pointer = size;
        trace->offset_pointer = offset;
        trace->zero = zero;
        trace->commit = commit;
        trace->inherit = inherit;
        trace->allocation = allocation;
        trace->protection = protection;
    }
#endif
    if (preferred && api.write(current_process(), base, &preferred, sizeof(preferred), nullptr) >= 0) {
#ifdef MSYS_SANDBOX_COMPAT_TRACE_LEGACY_PERL_MAP
        if (trace)
            trace->forced = true;
#endif
        const auto status = map();
        agent_log(state, "image mapping requested base", reinterpret_cast<ULONG_PTR>(preferred));
        agent_log(state, "image mapping status", static_cast<ULONG>(status));
        if (status >= 0) {
#ifdef MSYS_SANDBOX_COMPAT_TRACE_LEGACY_PERL_MAP
            if (trace)
                report_legacy_map_with_owner(state, *trace);
#endif
            if (state.trace) {
                ULONG_PTR actual = 0;
                SIZE_T received = 0;
                if (api.read(current_process(), base, &actual, sizeof(actual), &received) >= 0 &&
                    received == sizeof(actual))
                    agent_log(state, "image mapping actual base", actual);
            }
            return status;
        }
        // Failed maps leave the native in/out fields untouched. Undo our own input change.
        const PVOID unspecified = nullptr;
        const auto restored = api.write(current_process(), base, &unspecified, sizeof(unspecified), nullptr);
#ifdef MSYS_SANDBOX_COMPAT_TRACE_LEGACY_PERL_MAP
        if (trace) {
            trace->restore_status = restored;
            trace->retried = restored >= 0;
            if (restored < 0)
                report_legacy_map_with_owner(state, *trace);
        }
#endif
        if (restored < 0)
            return restored;
        agent_log(state, "image mapping retry with original base", static_cast<ULONG>(status));
    }
    const auto status = map();
#ifdef MSYS_SANDBOX_COMPAT_TRACE_LEGACY_PERL_MAP
    if (trace)
        report_legacy_map_with_owner(state, *trace);
#endif
    return status;
}

} // namespace

extern "C" __declspec(dllexport) NTSTATUS NTAPI hook_map(
    HANDLE section, HANDLE process, PVOID *base, ULONG_PTR zero, SIZE_T commit,
    PLARGE_INTEGER offset, PSIZE_T size, ULONG inherit, ULONG allocation, ULONG protection) {
    return map_view(section, process, base, zero, commit, offset, size, inherit, allocation, protection,
                    _ReturnAddress(), true, false, 0, [&](const NativeApi &api) {
        return api.map_section(section, process, base, zero, commit, offset, size, inherit,
                               allocation, protection);
    });
}

extern "C" __declspec(dllexport) NTSTATUS NTAPI hook_map_ex(
    HANDLE section, HANDLE process, PVOID *base, PLARGE_INTEGER offset, PSIZE_T size,
    ULONG allocation, ULONG protection, PMEM_EXTENDED_PARAMETER parameters, ULONG count) {
    constexpr ULONG different_image_base_ok = 0x00800000;
    const auto &api = g_agent_state.api;
    SectionBasic basic{};
    // Leave extended address constraints and non-image views to the original call.
    const bool use_placement = !count && !(allocation & ~different_image_base_ok) &&
        api.query_section(section, 0, &basic, sizeof(basic), nullptr) >= 0 && (basic.attributes & SEC_IMAGE);
    return map_view(section, process, base, 0, 0, offset, size, 0, allocation, protection,
                    _ReturnAddress(), use_placement, true, count, [&](const NativeApi &original) {
        return original.map_section_ex(section, process, base, offset, size, allocation, protection,
                                       parameters, count);
    });
}
