#include "agent_runtime.h"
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

void trace_cygheap_window(AgentState &state, bool before_loader) {
    constexpr uintptr_t begin = 0x800000000ULL;
    constexpr uintptr_t end = 0xa00000000ULL;
    static volatile LONG observed;
    if (!state.trace || state.local.runtime == RuntimeKind::native)
        return;
    if (before_loader)
        _InterlockedExchange(&observed, 0);
    else if (_InterlockedCompareExchange(&observed, 0, 0))
        return;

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
            return;
        }
        if (info.State != MEM_FREE) {
            if (_InterlockedExchange(&observed, 1))
                return;
            agent_log(state, before_loader ? "cygheap occupied before loader pid"
                                           : "cygheap occupied after section map pid", pid());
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
            return;
        }
        const auto next = reinterpret_cast<uintptr_t>(info.BaseAddress) + info.RegionSize;
        if (next <= address)
            return;
        address = next;
    }
    if (before_loader)
        agent_log(state, "cygheap free before loader pid", pid());
}

extern "C" __declspec(dllexport) NTSTATUS NTAPI hook_map(HANDLE section, HANDLE process,
                                                         PVOID *base, ULONG_PTR zero, SIZE_T commit,
                                                         PLARGE_INTEGER offset, PSIZE_T size,
                                                         ULONG inherit, ULONG allocation,
                                                         ULONG protection) {
    auto &state = g_agent_state;
    register_unwind();
    const auto &api = state.api;
    const auto map = [&] {
        const auto status = api.map_section(section, process, base, zero, commit, offset, size,
                                            inherit, allocation, protection);
        if (status >= 0 && process == current_process())
            trace_cygheap_window(state, false);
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
