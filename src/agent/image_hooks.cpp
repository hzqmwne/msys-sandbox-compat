#include "agent_runtime.h"
#include "msys_sandbox_compat/pe_view.h"
#include <intrin.h>

using namespace msys_sandbox_compat;

namespace {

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

    struct SectionBasic {
        PVOID base;
        ULONG attributes;
        LARGE_INTEGER size;
    } basic{};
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

bool trace_cygheap_window(AgentState &state, const char *phase, bool log_free) {
    constexpr uintptr_t begin = 0x800000000ULL;
    constexpr uintptr_t end = 0xa00000000ULL;
    auto &observed = state.local.diagnostic_observed;
    if (!state.trace || state.local.runtime == RuntimeKind::native ||
        _InterlockedCompareExchange(&observed, 0, 0))
        return false;

    const auto self = current_process();
    const auto pid = [&] {
        PROCESS_BASIC_INFORMATION basic{};
        if (state.api.query_process(self, ProcessBasicInformation, &basic, sizeof(basic), nullptr) < 0)
            return ULONG_PTR{0};
        return static_cast<ULONG_PTR>(basic.UniqueProcessId);
    };
    for (auto address = begin; address < end;) {
        MEMORY_BASIC_INFORMATION info{};
        const auto status = state.api.query_memory(self, reinterpret_cast<void *>(address), 0,
                                                   &info, sizeof(info), nullptr);
        if (status < 0 || !info.RegionSize) {
            agent_log(state, "cygheap snapshot query failed pid", pid());
            agent_log(state, "cygheap snapshot query status", static_cast<ULONG>(status));
            return false;
        }
        const auto held = _InterlockedCompareExchangePointer(
            &state.local.diagnostic_heap_reservation, nullptr, nullptr);
        if (info.State != MEM_FREE && (!held || info.AllocationBase != held)) {
            if (_InterlockedExchange(&observed, 1))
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
        agent_log(state, "cygheap free before original loader pid", pid());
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

bool trace_self(AgentState &state, HANDLE process) {
    return state.trace && state.local.runtime != RuntimeKind::native &&
           !_InterlockedCompareExchange(&state.local.diagnostic_observed, 0, 0) &&
           is_self_process(state.api, process);
}

void release_on_runtime_map(AgentState &state, HANDLE process, const PVOID *base) {
    if (!_InterlockedCompareExchangePointer(&state.local.diagnostic_heap_reservation, nullptr, nullptr) ||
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
    if (wide_equal(path.name.Buffer + last, chars - last,
                   cygwin ? L"cygwin1.dll" : L"msys-2.0.dll", cygwin ? 11 : 12))
        release_diagnostic_heap(state, cygwin ? "mapview matched cygwin1.dll pid"
                                              : "mapview matched msys-2.0.dll pid");
}

void trace_call_result(AgentState &state, const void *caller, NTSTATUS status, const void *output) {
    agent_log(state, "cygheap snapshot syscall caller", reinterpret_cast<ULONG_PTR>(caller));
    agent_log(state, "cygheap snapshot syscall status", static_cast<ULONG>(status));
    ULONG_PTR value = 0;
    if (status >= 0 && output &&
        state.api.read(current_process(), output, &value, sizeof(value), nullptr) >= 0)
        agent_log(state, "cygheap snapshot syscall output", value);
}
} // namespace

extern "C" __declspec(dllexport) NTSTATUS NTAPI hook_trace_allocate(
    HANDLE process, PVOID *base, ULONG_PTR zero, PSIZE_T size, ULONG type, ULONG protection) {
    auto &state = g_agent_state;
    const auto caller = _ReturnAddress();
    const bool self = trace_self(state, process);
    if (self && trace_cygheap_window(state, "cygheap occupied before NtAllocateVirtualMemory pid"))
        agent_log(state, "cygheap snapshot next syscall caller", reinterpret_cast<ULONG_PTR>(caller));
    const auto status = state.api.allocate(process, base, zero, size, type, protection);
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
    const auto status = state.api.allocate_ex(process, base, size, type, protection, parameters, count);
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
    if (self && trace_cygheap_window(state, "cygheap occupied before NtCreateThreadEx pid"))
        agent_log(state, "cygheap snapshot next syscall caller", reinterpret_cast<ULONG_PTR>(caller));
    const auto status = state.api.create_thread_ex(thread, access, attributes, process, start,
                                                   argument, flags, zero, stack, max_stack, parameters);
    if (self && trace_cygheap_window(state, "cygheap occupied after NtCreateThreadEx pid")) {
        trace_call_result(state, caller, status, thread);
        agent_log(state, "cygheap snapshot new thread entry", reinterpret_cast<ULONG_PTR>(start));
        agent_log(state, "cygheap snapshot new thread requested stack reserve", max_stack);
    }
    return status;
}

extern "C" __declspec(dllexport) NTSTATUS NTAPI hook_map(HANDLE section, HANDLE process,
                                                         PVOID *base, ULONG_PTR zero, SIZE_T commit,
                                                         PLARGE_INTEGER offset, PSIZE_T size,
                                                         ULONG inherit, ULONG allocation,
                                                         ULONG protection) {
    auto &state = g_agent_state;
    register_unwind();
    const auto &api = state.api;
    const auto caller = _ReturnAddress();
    const bool self = trace_self(state, process);
    const auto map = [&] {
        if (self && trace_cygheap_window(state, "cygheap occupied before NtMapViewOfSection pid"))
            agent_log(state, "cygheap snapshot next syscall caller", reinterpret_cast<ULONG_PTR>(caller));
        const auto status = api.map_section(section, process, base, zero, commit, offset, size,
                                            inherit, allocation, protection);
        if (self && trace_cygheap_window(state, "cygheap occupied after NtMapViewOfSection pid"))
            trace_call_result(state, caller, status, base);
        if (status >= 0 && state.diagnostic_heap_handoff == DiagnosticHeapHandoff::map_view)
            release_on_runtime_map(state, process, base);
        return status;
    };
    // Leave aliased in/out arguments to the original call.
    if (!base || (reinterpret_cast<uintptr_t>(base) % alignof(PVOID)) ||
        base == reinterpret_cast<PVOID *>(offset) || base == reinterpret_cast<PVOID *>(size))
        return map();

    const auto preferred = preferred_view_base(api, section, base, zero);
    if (preferred && api.write(current_process(), base, &preferred, sizeof(preferred), nullptr) >= 0) {
        const auto status = map();
        agent_log(state, "image mapping requested base", reinterpret_cast<ULONG_PTR>(preferred));
        agent_log(state, "image mapping status", static_cast<ULONG>(status));
        if (status >= 0) {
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
        if (restored < 0)
            return restored;
        agent_log(state, "image mapping retry with original base", static_cast<ULONG>(status));
    }
    return map();
}
