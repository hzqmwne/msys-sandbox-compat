#include "msys_sandbox_compat/agent_payload.h"
#include "msys_sandbox_compat/bind_agent_api.h"
#include "msys_sandbox_compat/process_ntdll.h"
#include <string.h>

namespace msys_sandbox_compat {

uintptr_t allocate_agent_near(const NativeApi &api, HANDLE process, ImageAbi abi, uintptr_t ntdll,
                              SIZE_T bytes) {
    constexpr auto alignment = uintptr_t{0x10000};
    constexpr auto end = msys_heap_base + msys_heap_extent;
    const auto extent = (bytes + alignment - 1) & ~(alignment - 1);
    const auto limit = abi == ImageAbi::x64 ? 0x70000000u : 0x5000000u;
    if (abi == ImageAbi::arm64ec && !api.allocate_ex)
        return 0;
    for (uintptr_t distance = 0x1000000; distance < limit && distance < ntdll; distance += 0x10000) {
        const auto base = (ntdll - distance) & ~(alignment - 1);
        if (base < end && (base >= msys_heap_base || extent > msys_heap_base - base))
            continue;
        auto address = reinterpret_cast<void *>(base);
        SIZE_T size = extent;
        if (abi == ImageAbi::arm64ec) {
            MEM_EXTENDED_PARAMETER ec{};
            ec.Type = MemExtendedParameterAttributeFlags;
            ec.ULong64 = MEM_EXTENDED_PARAMETER_EC_CODE;
            if (api.allocate_ex(process, &address, &size, MEM_RESERVE,
                                PAGE_EXECUTE_READ | PAGE_TARGETS_INVALID, &ec, 1) < 0)
                continue;
            auto reserved = address;
            if (api.allocate(process, &address, 0, &size, MEM_COMMIT, PAGE_READWRITE) >= 0)
                return reinterpret_cast<uintptr_t>(address);
            size = 0;
            if (api.free(process, &reserved, &size, MEM_RELEASE) < 0)
                return 0;
        } else if (api.allocate(process, &address, 0, &size, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE) >= 0) {
            return reinterpret_cast<uintptr_t>(address);
        }
    }
    return 0;
}

static NTSTATUS copy_agent_payloads(const NativeApi &api, HANDLE process, const AgentPayloads &source,
                                    AgentPayloads &remote, void *allocation, SIZE_T region_size) {
    auto at = static_cast<BYTE *>(allocation);
    for (size_t i = 0; i < agent_payload_count; ++i) {
        const auto &image = source[i];
        if (!image.size) {
            remote[i] = {};
            continue;
        }
        SIZE_T transferred = 0;
        const auto status = api.write(process, at, image.bytes, image.size, &transferred);
        if (status < 0 || transferred != image.size)
            return status < 0 ? status : status_unsuccessful;
        remote[i] = {at, image.size};
        at += image.size;
    }
    ULONG old = 0;
    return api.protect(process, &allocation, &region_size, PAGE_READONLY, &old);
}

static NTSTATUS install_agent_image(const NativeApi &api, HANDLE process, ImageAbi abi, AgentState &state,
                             const AgentLayout &layout, BYTE *mapped, uintptr_t startup,
                             uintptr_t stack_probe) {
    if (!startup || (!stack_probe && abi != ImageAbi::arm64ec) ||
        relocate_agent_image(mapped, state.self_size, state.self_base))
        return status_invalid_image;
    memcpy(mapped + layout.stack_probe, &stack_probe, sizeof(stack_probe));
    const auto instructions = abi == ImageAbi::x64 ? HookInstructionSet::x64 : HookInstructionSet::arm64;
    memset(state.hooks, 0, sizeof(state.hooks));
    const auto trampolines = state.self_base + layout.thunks;
    visit_hooks(state.api, [&](HookId id, const char *, const auto &entry) {
        const auto index = static_cast<size_t>(id);
        if (const auto handler = layout.entries[index])
            state.hooks[index] = {reinterpret_cast<uintptr_t>(entry), state.self_base + handler,
                                  trampolines + index * hook_trampoline_bytes, instructions};
    });
    constexpr auto start = static_cast<size_t>(HookId::startup);
    state.hooks[start] = {startup, state.self_base + layout.entries[start],
                          trampolines + start * hook_trampoline_bytes, instructions};
    if (layout.native_calls) {
        AgentNativeCalls calls{};
        calls.trampolines = trampolines;
        calls.trampoline_end = calls.trampolines + hook_count * hook_trampoline_bytes;
        calls.count = AgentNativeCalls::api_count + 1;
        memcpy(calls.entries, &state.api, sizeof(state.api));
        calls.entries[AgentNativeCalls::api_count] = startup;
        memcpy(mapped + layout.native_calls, &calls, sizeof(calls));
    }
    memcpy(mapped + layout.state, &state, sizeof(state));
    auto remote = reinterpret_cast<void *>(state.self_base);
    SIZE_T written = 0;
    auto status = api.write(process, remote, mapped, state.self_size, &written);
    if (status < 0 || written != state.self_size)
        return status < 0 ? status : status_unsuccessful;
    auto remote_state = reinterpret_cast<AgentState *>(state.self_base + layout.state);
    status = install_hooks(api, process, state, bit(HookId::startup), remote_state->local.loader_entry);
    return status >= 0 ? protect_agent(api, process, mapped, state) : status;
}

NTSTATUS install_process_agent(HANDLE process, const AgentState &source, const AgentPayloads &payloads,
                               bool verify_contract) {
    const auto &api = source.api;
    ProcessNtdll target(api);
    auto status = target.open(process, source.ntdll_base);
    if (status < 0)
        return status;
    const auto abi = target.abi();
    const auto &payload = payloads[payload_index(abi)];
    const auto size = agent_image_size(payload.bytes, payload.size);
    if (!size)
        return status_not_supported;
    NativeBuffer storage(api, size);
    NativeBuffer context(api, sizeof(AgentState));
    if (!storage || !context)
        return status_unsuccessful;
    auto &staged = *context.as<AgentState>();
    staged = source;
    memset(&staged.local, 0, sizeof(staged.local));
    staged.parent = source.local.image;
    staged.ntdll_base = target.base();
    if (bind_agent_api(staged, abi, staged.trace != 0,
                       [&](const char *name) { return target.entry(name); }, staged.api))
        return status_not_supported;

    AgentLayout layout{};
    auto bytes = storage.as<BYTE>();
    const auto hooks = selected_hooks(source.modules(), source.propagate != 0,
                                      staged.api.map_section_ex != nullptr);
    if (map_agent_image(payload.bytes, payload.size, bytes, size, hooks, abi, layout,
                        verify_contract))
        return status_invalid_image;
    constexpr SIZE_T page_mask = 0xfff;
    const SIZE_T payload_offset = (size + page_mask) & ~page_mask;
    SIZE_T payload_size = 0;
    if (source.propagate) {
        for (const auto &image : payloads) {
            if (image.size > max_agent_image_size || (image.size && !image.bytes))
                return status_invalid_image;
            payload_size += image.size;
        }
    }
    staged.self_base = allocate_agent_near(api, process, abi, target.base(),
                                           payload_offset + payload_size);
    if (!staged.self_base)
        return status_conflicting_addresses;
    staged.self_size = static_cast<uint32_t>(size);
    if (payload_size) {
        auto data = reinterpret_cast<void *>(staged.self_base + payload_offset);
        status = copy_agent_payloads(api, process, payloads, staged.payloads, data, payload_size);
        if (status < 0)
            return status;
    }
    if (source.trace_file) {
        staged.trace_file = nullptr;
        status = api.duplicate_object(current_process(), source.trace_file, process,
                                      &staged.trace_file, 0, 0, DUPLICATE_SAME_ACCESS);
        if (status < 0) {
            agent_log(source, "child trace file unavailable", static_cast<ULONG>(status));
            staged.trace = 0;
        }
    }
    const auto startup = target.entry("LdrInitializeThunk");
    const auto stack_probe = abi == ImageAbi::arm64ec ? 0 : target.entry("__chkstk");
    return install_agent_image(api, process, abi, staged, layout, bytes, startup, stack_probe);
}
} // namespace msys_sandbox_compat
