#pragma once

#include <stddef.h>
#include <stdint.h>

namespace msys_sandbox_compat {

constexpr size_t hook_patch_bytes = 5;
constexpr size_t hook_source_bytes = 32;
constexpr size_t hook_trampoline_bytes = 64;
enum class HookInstructionSet { x64, arm64 };
constexpr size_t hook_patch_size(HookInstructionSet instructions) {
    return instructions == HookInstructionSet::arm64 ? sizeof(uint32_t) : hook_patch_bytes;
}

// Addresses belong to the target process; bytes belong to the caller. Backends
// must not dereference target-process addresses or depend on loader/CRT state.
struct HookRequest {
    uintptr_t target;
    uintptr_t handler;
    uintptr_t trampoline;
    const unsigned char *source;
    size_t source_size;
    HookInstructionSet instructions = HookInstructionSet::x64;
};

struct HookPlan {
    unsigned char patch[hook_patch_bytes];
    unsigned char trampoline[hook_trampoline_bytes];
    uint8_t consumed;
};

enum class HookPlanError { none, input, instruction, branch, range, capacity };

// Pure planning boundary. The installer owns remote reads, verification,
// protection, writes and instruction-cache flush. The caller terminates the
// suspended new process on failure. The x64 entry patch is E9 rel32 to handler.
HookPlanError plan_inline_hook(const HookRequest &request, HookPlan &plan);

} // namespace msys_sandbox_compat
