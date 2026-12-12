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

struct SectionBasic {
    PVOID base;
    ULONG attributes;
    LARGE_INTEGER size;
};

bool section_basic(const NativeApi &api, HANDLE section, SectionBasic &info) {
    return api.query_section(section, 0, &info, sizeof(info), nullptr) >= 0;
}

PVOID preferred_view_base(const NativeApi &api, HANDLE section, const SectionBasic &basic,
                           ULONG_PTR zero) {
    if (!(basic.attributes & SEC_IMAGE))
        return nullptr;

    SectionImageInformation flags{};
    if (api.query_section(section, 1, &flags, sizeof(flags), nullptr) < 0 ||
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
void release_view(AgentState &state, HANDLE section, HANDLE process, uintptr_t address,
                  PLARGE_INTEGER offset, PSIZE_T size, const SectionBasic *known = nullptr) {
    if (!state.local.loader_heap.active || address >= msys_heap_base + msys_heap_extent ||
        (address & 0xffff) || !size)
        return;
    const auto &api = state.api;
    SIZE_T extent = 0;
    if (api.read(current_process(), size, &extent, sizeof(extent), nullptr) < 0 ||
        !loader_heap_self(api, process))
        return;
    if (!extent) {
        SectionBasic info{};
        LARGE_INTEGER start{};
        if ((!known && !section_basic(api, section, info)) ||
            (offset && api.read(current_process(), offset, &start, sizeof(start), nullptr) < 0))
            return;
        const auto total = known ? known->size.QuadPart : info.size.QuadPart;
        if (start.QuadPart < 0 || start.QuadPart >= total)
            return;
        extent = static_cast<SIZE_T>(total - (start.QuadPart & ~0xffffLL));
    }
    handoff_loader_view(state, address, extent);
}

template <typename Map>
NTSTATUS map_view(AgentState &state, HANDLE section, HANDLE process, PVOID *base, ULONG_PTR zero,
                  PLARGE_INTEGER offset, PSIZE_T size, ULONG allocation, bool allow_preferred, Map map) {
    const auto &api = state.api;
    const bool prefer = allow_preferred && state.enabled(Module::dll_placement);
    if ((!prefer && !state.local.loader_heap.active) || !base ||
        (allocation & MEM_REPLACE_PLACEHOLDER) ||
        (reinterpret_cast<uintptr_t>(base) % alignof(PVOID)) ||
        base == reinterpret_cast<PVOID *>(offset) || base == reinterpret_cast<PVOID *>(size) ||
        (offset && reinterpret_cast<void *>(offset) == size))
        return map();

    uintptr_t requested = 0;
    if (api.read(current_process(), base, &requested, sizeof(requested), nullptr) < 0)
        return map();
    if (requested) {
        release_view(state, section, process, requested, offset, size);
        return map();
    }
    if (!prefer)
        return map();

    SectionBasic info{};
    if (!section_basic(api, section, info))
        return map();
    const auto preferred = preferred_view_base(api, section, info, zero);
    if (preferred && api.write(current_process(), base, &preferred, sizeof(preferred), nullptr) >= 0) {
        release_view(state, section, process, reinterpret_cast<uintptr_t>(preferred), offset, size, &info);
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
} // namespace

extern "C" __declspec(dllexport) NTSTATUS NTAPI hook_map(
    HANDLE section, HANDLE process, PVOID *base, ULONG_PTR zero, SIZE_T commit,
    PLARGE_INTEGER offset, PSIZE_T size, ULONG inherit, ULONG allocation, ULONG protection) {
    auto &state = g_agent_state;
    register_unwind();
    return map_view(state, section, process, base, zero, offset, size, allocation, true, [&] {
        return state.api.map_section(section, process, base, zero, commit, offset, size, inherit,
                                     allocation, protection);
    });
}

extern "C" __declspec(dllexport) NTSTATUS NTAPI hook_map_ex(
    HANDLE section, HANDLE process, PVOID *base, PLARGE_INTEGER offset, PSIZE_T size,
    ULONG allocation, ULONG protection, PMEM_EXTENDED_PARAMETER parameters, ULONG count) {
    auto &state = g_agent_state;
    register_unwind();
    const auto map = [&] {
        return state.api.map_section_ex(section, process, base, offset, size, allocation,
                                        protection, parameters, count);
    };
    // Preserve extended address requirements on requests left to Windows.
    return map_view(state, section, process, base, 0, offset, size, allocation, count == 0, map);
}
