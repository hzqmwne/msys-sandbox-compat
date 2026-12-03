#pragma once

#include "agent.h"
#include "pe_view.h"

namespace msys_sandbox_compat {
inline constexpr size_t max_agent_image_size = 1024 * 1024;
constexpr size_t payload_index(ImageAbi abi) { return static_cast<size_t>(abi) - 1; }
constexpr WORD payload_resource_id(ImageAbi abi) { return static_cast<WORD>(100 + payload_index(abi) + 1); }

struct AgentLayout {
    uint32_t entries[hook_count]{};
    uint32_t state = 0;
    uint32_t thunks = 0;
    uint32_t stack_probe = 0;
    uint32_t native_calls = 0;
};

size_t agent_image_size(const BYTE *raw, size_t size);
// The caller owns zero-initialized image storage. Errors are static strings
// so the runtime relay can use the same parser before loading any libraries.
const char *map_agent_image(const BYTE *raw, size_t size, BYTE *mapped, size_t mapped_size,
                            uint32_t required_hooks, ImageAbi abi, AgentLayout &result);
const char *relocate_agent_image(BYTE *mapped, size_t size, uintptr_t base);
uintptr_t allocate_agent_near(const NativeApi &api, HANDLE process, ImageAbi abi, uintptr_t ntdll,
                              SIZE_T bytes);
NTSTATUS copy_agent_payloads(const NativeApi &api, HANDLE process, const AgentPayloads &source,
                              AgentPayloads &remote);
NTSTATUS install_agent_image(const NativeApi &api, HANDLE process, ImageAbi abi, AgentState &state,
                             const AgentLayout &layout, BYTE *mapped, uintptr_t startup,
                             uintptr_t stack_probe, const ParentStartData &parent);
NTSTATUS install_arm_descendant(HANDLE process, AgentState &source, USHORT machine);
} // namespace msys_sandbox_compat
