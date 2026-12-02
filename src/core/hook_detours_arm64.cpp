// The relocation engine is from Microsoft Detours, under third_party/LICENSE.detours.
#define DETOURS_ARM64_OFFLINE_LIBRARY
#define MSYS_COMPAT_DETOURS_ARM64
#include "detours/disasm.cpp"

#include "msys_sandbox_compat/inline_hook.h"
#include <string.h>

namespace msys_sandbox_compat {
namespace {
constexpr size_t instruction_bytes = sizeof(uint32_t);
constexpr int64_t branch_limit = 1ll << 27;

bool direct_branch(uintptr_t source, uintptr_t destination, uint32_t &instruction) {
    const auto delta = static_cast<int64_t>(destination - source);
    if (delta < -branch_limit || delta >= branch_limit)
        return false;
    instruction = 0x14000000 | (static_cast<uint32_t>(delta >> 2) & 0x03ffffff);
    return true;
}
}

HookPlanError plan_arm64_inline_hook(const HookRequest &request, HookPlan &plan) {
    plan = {};
    if (!request.source || request.source_size < instruction_bytes ||
        request.source_size > hook_source_bytes || !request.target || !request.handler ||
        !request.trampoline || ((request.target | request.handler | request.trampoline) & 3) ||
        request.target > UINTPTR_MAX - instruction_bytes ||
        request.trampoline > UINTPTR_MAX - hook_trampoline_bytes)
        return HookPlanError::input;

    uint32_t patch = 0;
    if (!direct_branch(request.target, request.handler, patch))
        return HookPlanError::range;
    uint32_t source = 0;
    memcpy(&source, request.source, sizeof(source));
    // The vendored decoder does not relocate the newer BC.cond encoding.
    if ((source & 0xff000010) == 0x54000010)
        return HookPlanError::instruction;
    DetourArm64Instruction relocated{};
    if (!relocate_detour_arm64(source, request.target, request.trampoline, relocated))
        return HookPlanError::range;
    if (relocated.branch_target == request.target)
        return HookPlanError::branch;
    // A longer Detours branch sequence materializes the target in x17.
    // Reserve this trampoline format for relocations that preserve x17.
    if (relocated.branch_target && relocated.size > 2 * instruction_bytes)
        return HookPlanError::range;
    uint32_t resume = 0;
    if (!direct_branch(request.trampoline + relocated.size, request.target + instruction_bytes, resume))
        return HookPlanError::range;

    memcpy(plan.patch, &patch, sizeof(patch));
    memcpy(plan.trampoline, relocated.words, relocated.size);
    memcpy(plan.trampoline + relocated.size, &resume, sizeof(resume));
    plan.consumed = static_cast<uint8_t>(instruction_bytes);
    return HookPlanError::none;
}
} // namespace msys_sandbox_compat
