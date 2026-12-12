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
} // namespace

bool compatible_address_parameters(const NativeApi &api, PMEM_EXTENDED_PARAMETER parameters,
                                   ULONG count) {
    if (!count)
        return true;
    // Each supported parameter kind can occur once. Keep the caller's array
    // intact and let Windows handle combinations outside the fixed form.
    MEM_EXTENDED_PARAMETER entries[2]{};
    if (!parameters || count > ARRAYSIZE(entries) ||
        api.read(current_process(), parameters, entries, count * sizeof(*entries), nullptr) < 0)
        return false;
    bool address = false, attributes = false;
    for (ULONG index = 0; index < count; ++index) {
        const auto &entry = entries[index];
        if (entry.Reserved)
            return false;
        if (entry.Type == MemExtendedParameterAddressRequirements && !address) {
            MEM_ADDRESS_REQUIREMENTS bounds{};
            if (!entry.Pointer ||
                api.read(current_process(), entry.Pointer, &bounds, sizeof(bounds), nullptr) < 0 ||
                bounds.LowestStartingAddress || bounds.HighestEndingAddress || bounds.Alignment)
                return false;
            address = true;
        } else if (entry.Type == MemExtendedParameterAttributeFlags && !attributes && !entry.ULong64) {
            attributes = true;
        } else {
            return false;
        }
    }
    return true;
}

namespace {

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
                          nullptr) < 0 ||
        !original || (reinterpret_cast<uintptr_t>(original) & 0xffff))
        return nullptr;
    return original;
}

SIZE_T view_extent(const NativeApi &api, HANDLE section, PLARGE_INTEGER offset, PSIZE_T size,
                   const SectionBasic *known = nullptr) {
    LARGE_INTEGER start{};
    SIZE_T extent = 0;
    if (!size || api.read(current_process(), size, &extent, sizeof(extent), nullptr) < 0 ||
        (offset && api.read(current_process(), offset, &start, sizeof(start), nullptr) < 0) ||
        start.QuadPart < 0 || (start.QuadPart & 0xffff))
        return 0;
    if (!extent || known) {
        SectionBasic info{};
        if (!known && !section_basic(api, section, info))
            return 0;
        const auto total = known ? known->size.QuadPart : info.size.QuadPart;
        if (start.QuadPart >= total)
            return 0;
        const auto available = static_cast<SIZE_T>(total - start.QuadPart);
        if (!extent)
            extent = available;
        if (extent > available)
            return 0;
    }
    if (extent > SIZE_MAX - 0xfff)
        return 0;
    return (extent + 0xfff) & ~SIZE_T{0xfff};
}

template <typename Map>
NTSTATUS map_view(AgentState &state, HANDLE section, HANDLE process, PVOID *base, ULONG_PTR zero,
                  PLARGE_INTEGER offset, PSIZE_T size, ULONG allocation,
                  PMEM_EXTENDED_PARAMETER parameters, ULONG count, Map map) {
    const auto &api = state.api;
    const bool prefer = state.enabled(Module::dll_placement);
    const bool hold = state.local.loader_heap.active;
    if ((!prefer && !hold) || !base || (allocation & (MEM_REPLACE_PLACEHOLDER | MEM_LARGE_PAGES)) ||
        (reinterpret_cast<uintptr_t>(base) % alignof(PVOID)) ||
        base == reinterpret_cast<PVOID *>(offset) || base == reinterpret_cast<PVOID *>(size) ||
        (offset && reinterpret_cast<void *>(offset) == size))
        return map();

    uintptr_t requested = 0;
    if (api.read(current_process(), base, &requested, sizeof(requested), nullptr) < 0)
        return map();
    if (requested) {
        if (hold && requested < msys_heap_base + msys_heap_extent && !(requested & 0xffff) &&
            compatible_address_parameters(api, parameters, count)) {
            const auto extent = view_extent(api, section, offset, size);
            if (extent && within_zero_bits(requested, extent, zero))
                handoff_loader_view(state, process, requested, extent);
        }
        return map();
    }
    if (!prefer || !compatible_address_parameters(api, parameters, count))
        return map();

    SectionBasic info{};
    if (!section_basic(api, section, info))
        return map();
    const auto preferred = preferred_view_base(api, section, info);
    if (!preferred)
        return map();
    const auto address = reinterpret_cast<uintptr_t>(preferred);
    const bool handoff = hold && address < msys_heap_base + msys_heap_extent &&
                         (address >= msys_heap_base ||
                          info.size.QuadPart > static_cast<LONGLONG>(msys_heap_base - address));
    SIZE_T extent = 0;
    if (handoff || zero) {
        extent = view_extent(api, section, offset, size, &info);
        if (!extent || !within_zero_bits(address, extent, zero))
            return map();
    }
    if (api.write(current_process(), base, &preferred, sizeof(preferred), nullptr) < 0)
        return map();

    if (handoff)
        handoff_loader_view(state, process, address, extent);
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
    return map_view(state, section, process, base, zero, offset, size, allocation, nullptr, 0, [&] {
        return state.api.map_section(section, process, base, zero, commit, offset, size, inherit,
                                     allocation, protection);
    });
}

extern "C" __declspec(dllexport) NTSTATUS NTAPI hook_map_ex(
    HANDLE section, HANDLE process, PVOID *base, PLARGE_INTEGER offset, PSIZE_T size,
    ULONG allocation, ULONG protection, PMEM_EXTENDED_PARAMETER parameters, ULONG count) {
    auto &state = g_agent_state;
    register_unwind();
    return map_view(state, section, process, base, 0, offset, size, allocation, parameters, count, [&] {
        return state.api.map_section_ex(section, process, base, offset, size, allocation,
                                        protection, parameters, count);
    });
}
