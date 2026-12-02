// x64 trampoline layout adapted from Microsoft's DetourAttachEx and
// detour_gen_jmp_indirect in Detours src/detours.cpp.
// Copyright (c) Microsoft Corporation. All rights reserved.
// Use is governed by the MIT license in third_party/LICENSE.detours.

#include "msys_sandbox_compat/inline_hook.h"
#include "detours/remote_disasm.h"
#include <string.h>

namespace msys_sandbox_compat {
HookPlanError plan_arm64_inline_hook(const HookRequest &request, HookPlan &plan);

namespace {
using Flow = DetourX64Instruction::Flow;

struct Trampoline {
    unsigned char *bytes;
    size_t code_end = 0;
    size_t data_begin = hook_trampoline_bytes;

    bool copy(const unsigned char *code, size_t length) {
        if (length > data_begin - code_end)
            return false;
        memcpy(bytes + code_end, code, length);
        code_end += length;
        return true;
    }

    bool indirect(Flow flow, uintptr_t target, unsigned char condition = 0) {
        constexpr size_t indirect_length = 6;
        const size_t conditional_length = flow == Flow::conditional ? 2 : 0;
        if (data_begin - code_end < conditional_length + indirect_length + sizeof(target))
            return false;
        if (conditional_length) {
            // Invert the condition and skip the indirect jump on fallthrough.
            bytes[code_end++] = 0x70 | (condition ^ 1);
            bytes[code_end++] = indirect_length;
        }
        data_begin -= sizeof(target);
        memcpy(bytes + data_begin, &target, sizeof(target));
        auto code = bytes + code_end;
        code[0] = 0xff;
        code[1] = flow == Flow::call ? 0x15 : 0x25;
        const auto displacement = static_cast<int32_t>(data_begin - code_end - indirect_length);
        memcpy(code + 2, &displacement, sizeof(displacement));
        code_end += indirect_length;
        return true;
    }
};

struct InstructionAlignment {
    size_t original;
    size_t relocated;
    size_t relocated_end;
    size_t target = hook_patch_bytes;
    unsigned char offset;
    unsigned char width;
};

// Detours recognizes one through eleven byte x86 NOPs and INT3 as filler.
size_t code_filler(const unsigned char *bytes, size_t available) {
    static constexpr unsigned char nops[][11] = {
        {0x90},
        {0x66, 0x90},
        {0x0f, 0x1f, 0x00},
        {0x0f, 0x1f, 0x40, 0x00},
        {0x0f, 0x1f, 0x44, 0x00, 0x00},
        {0x66, 0x0f, 0x1f, 0x44, 0x00, 0x00},
        {0x0f, 0x1f, 0x80, 0x00, 0x00, 0x00, 0x00},
        {0x0f, 0x1f, 0x84, 0x00, 0x00, 0x00, 0x00, 0x00},
        {0x66, 0x0f, 0x1f, 0x84, 0x00, 0x00, 0x00, 0x00, 0x00},
        {0x66, 0x66, 0x0f, 0x1f, 0x84, 0x00, 0x00, 0x00, 0x00, 0x00},
        {0x66, 0x66, 0x66, 0x0f, 0x1f, 0x84, 0x00, 0x00, 0x00, 0x00, 0x00},
    };
    if (*bytes == 0xcc || *bytes == 0)
        return 1;
    for (size_t i = 0; i < sizeof(nops) / sizeof(*nops) && i < available; ++i) {
        size_t byte = 0;
        while (byte <= i && bytes[byte] == nops[i][byte])
            ++byte;
        if (byte > i)
            return i + 1;
    }
    return 0;
}

bool fix_internal_branches(unsigned char *bytes, const InstructionAlignment *alignments, size_t count) {
    for (size_t i = 0; i < count; ++i) {
        const auto &branch = alignments[i];
        if (branch.target == hook_patch_bytes)
            continue;
        size_t j = 0;
        while (j < count && alignments[j].original != branch.target)
            ++j;
        if (j == count)
            return false;
        // Both offsets are in the same trampoline, including rel8 branches.
        const auto displacement = static_cast<int32_t>(alignments[j].relocated) -
                                  static_cast<int32_t>(branch.relocated_end);
        memcpy(bytes + branch.relocated + branch.offset, &displacement, branch.width);
    }
    return true;
}
} // namespace

HookPlanError plan_inline_hook(const HookRequest &request, HookPlan &plan) {
    if (request.instructions == HookInstructionSet::arm64)
        return plan_arm64_inline_hook(request, plan);
    plan = {};
    if (!request.source || request.source_size < hook_patch_bytes ||
        request.source_size > hook_source_bytes || !request.target || !request.handler ||
        !request.trampoline || request.target > UINTPTR_MAX - hook_source_bytes ||
        request.trampoline > UINTPTR_MAX - hook_trampoline_bytes)
        return HookPlanError::input;

    const auto next = request.target + hook_patch_bytes;
    if (request.handler < next ? next - request.handler > uintptr_t(INT32_MAX) + 1
                               : request.handler - next > uintptr_t(INT32_MAX))
        return HookPlanError::range;
    const auto entry_offset = static_cast<int32_t>(request.handler - next);
    plan.patch[0] = 0xe9;
    memcpy(plan.patch + 1, &entry_offset, sizeof(entry_offset));

    Trampoline trampoline{plan.trampoline};
    InstructionAlignment alignments[hook_patch_bytes]{};
    size_t count = 0, consumed = 0, last_branch_target = 0;
    while (consumed < hook_patch_bytes) {
        DetourX64Instruction instruction;
        if (!relocate_detour_x64(request.source + consumed, request.source_size - consumed,
                                 request.target + consumed,
                                 request.trampoline + trampoline.code_end, instruction))
            return HookPlanError::instruction;
        if (instruction.relative_branch && instruction.operand_override)
            return HookPlanError::instruction;

        auto &alignment = alignments[count++];
        alignment.original = consumed;
        alignment.relocated = trampoline.code_end;
        const auto target = instruction.branch_target - request.target;
        const bool internal = instruction.relative_branch && target < hook_patch_bytes;
        if (internal) {
            // A call into the overwritten bytes can use its return address
            // as data. Preserve the existing restriction for that pattern.
            if (instruction.flow == Flow::call)
                return HookPlanError::branch;
            alignment.target = target;
            alignment.offset = instruction.branch_offset;
            alignment.width = instruction.branch_width;
            if (last_branch_target < target)
                last_branch_target = target;
        } else if (instruction.flow == Flow::loop) {
            return HookPlanError::branch;
        }

        if (instruction.out_of_range && !internal) {
            if (!instruction.relative_branch)
                return HookPlanError::range;
            if (!trampoline.indirect(instruction.flow, instruction.branch_target, instruction.condition))
                return HookPlanError::capacity;
        } else if (!trampoline.copy(instruction.bytes, instruction.relocated_length)) {
            return HookPlanError::capacity;
        }
        alignment.relocated_end = trampoline.code_end;
        consumed += instruction.length;

        if ((instruction.flow == Flow::jump || instruction.flow == Flow::stop) &&
            consumed > last_branch_target)
            break;
    }

    // Consume the padding needed by the entry branch without emitting it.
    while (consumed < hook_patch_bytes) {
        const auto filler = code_filler(request.source + consumed, request.source_size - consumed);
        if (!filler)
            return HookPlanError::capacity;
        consumed += filler;
    }
    if (!fix_internal_branches(plan.trampoline, alignments, count))
        return HookPlanError::branch;

    if (!trampoline.indirect(Flow::jump, request.target + consumed))
        return HookPlanError::capacity;
    memset(plan.trampoline + trampoline.code_end, 0xcc, trampoline.data_begin - trampoline.code_end);
    plan.consumed = static_cast<uint8_t>(consumed);
    return HookPlanError::none;
}

} // namespace msys_sandbox_compat
