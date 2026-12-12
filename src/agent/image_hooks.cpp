#include "agent_runtime.h"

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

struct SectionBasic {
    PVOID base;
    ULONG attributes;
    LARGE_INTEGER size;
};

bool section_basic(const NativeApi &api, HANDLE section, SectionBasic &info) {
    return api.query_section(section, 0, &info, sizeof(info), nullptr) >= 0;
}

PVOID preferred_view_base(const NativeApi &api, HANDLE section, const SectionBasic &basic) {
    if (!(basic.attributes & SEC_IMAGE))
        return nullptr;

    SectionImageInformation flags{};
    if (api.query_section(section, 1, &flags, sizeof(flags), nullptr) < 0 ||
        (flags.dll_characteristics & IMAGE_DLLCHARACTERISTICS_DYNAMIC_BASE))
        return nullptr;

    PVOID original = nullptr;
    // SectionOriginalBaseInformation identifies the preferred base of this section.
    if (api.query_section(section, section_original_base_information, &original, sizeof(original),
                          nullptr) < 0)
        return nullptr;
    return original;
}

SIZE_T view_extent(const NativeApi &api, HANDLE section, PLARGE_INTEGER offset, PSIZE_T size,
                   const SectionBasic *known = nullptr) {
    SIZE_T extent = 0;
    if (!size || api.read(current_process(), size, &extent, sizeof(extent), nullptr) < 0)
        return 0;
    if (extent)
        return extent;

    LARGE_INTEGER start{};
    if ((offset && api.read(current_process(), offset, &start, sizeof(start), nullptr) < 0) ||
        start.QuadPart < 0)
        return 0;
    SectionBasic info{};
    if (!known && !section_basic(api, section, info))
        return 0;
    const auto total = known ? known->size.QuadPart : info.size.QuadPart;
    return start.QuadPart < total ? static_cast<SIZE_T>(total - start.QuadPart) : 0;
}

template <typename Map>
NTSTATUS map_view(AgentState &state, HANDLE section, HANDLE process, PVOID *base,
                  PLARGE_INTEGER offset, PSIZE_T size, Map map) {
    const auto &api = state.api;
    const bool prefer = state.enabled(Module::dll_placement);
    const bool hold = state.local.loader_heap.active;
    if ((!prefer && !hold) || !base || (reinterpret_cast<uintptr_t>(base) % alignof(PVOID)) ||
        base == reinterpret_cast<PVOID *>(offset) || base == reinterpret_cast<PVOID *>(size) ||
        (offset && reinterpret_cast<void *>(offset) == size))
        return map();

    uintptr_t requested = 0;
    if (api.read(current_process(), base, &requested, sizeof(requested), nullptr) < 0)
        return map();
    if (requested) {
        if (hold && requested < msys_heap_base + msys_heap_extent) {
            const auto extent = view_extent(api, section, offset, size);
            handoff_loader_view(state, process, requested, extent);
        }
        return map();
    }
    if (!prefer)
        return map();

    SectionBasic info{};
    if (!section_basic(api, section, info))
        return map();
    const auto preferred = preferred_view_base(api, section, info);
    if (!preferred || api.write(current_process(), base, &preferred, sizeof(preferred), nullptr) < 0)
        return map();

    const auto address = reinterpret_cast<uintptr_t>(preferred);
    if (hold && address < msys_heap_base + msys_heap_extent) {
        const auto extent = view_extent(api, section, offset, size, &info);
        handoff_loader_view(state, process, address, extent);
    }
    const auto status = map();
    agent_log(state, "image mapping requested base", address);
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
    const PVOID unspecified = nullptr;
    const auto restored = api.write(current_process(), base, &unspecified, sizeof(unspecified), nullptr);
    if (restored < 0)
        return restored;
    agent_log(state, "image mapping retry with original base", static_cast<ULONG>(status));
    return map();
}
} // namespace

extern "C" __declspec(dllexport) NTSTATUS NTAPI hook_map(
    HANDLE section, HANDLE process, PVOID *base, ULONG_PTR zero, SIZE_T commit,
    PLARGE_INTEGER offset, PSIZE_T size, ULONG inherit, ULONG allocation, ULONG protection) {
    auto &state = g_agent_state;
    register_unwind();
    return map_view(state, section, process, base, offset, size, [&] {
        return state.api.map_section(section, process, base, zero, commit, offset, size, inherit,
                                     allocation, protection);
    });
}

extern "C" __declspec(dllexport) NTSTATUS NTAPI hook_map_ex(
    HANDLE section, HANDLE process, PVOID *base, PLARGE_INTEGER offset, PSIZE_T size,
    ULONG allocation, ULONG protection, PMEM_EXTENDED_PARAMETER parameters, ULONG count) {
    auto &state = g_agent_state;
    register_unwind();
    return map_view(state, section, process, base, offset, size, [&] {
        return state.api.map_section_ex(section, process, base, offset, size, allocation,
                                        protection, parameters, count);
    });
}
