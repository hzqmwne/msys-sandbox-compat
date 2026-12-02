/*
 * Trampoline chaining policy adapted from MinHook v1.3.4 src/trampoline.c.
 * Copyright (C) 2009-2017 Tsuda Kageyu. All rights reserved.
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions are met:
 * 1. Redistributions of source code must retain the above copyright notice,
 *    this list of conditions and the following disclaimer.
 * 2. Redistributions in binary form must reproduce the above copyright notice,
 *    this list of conditions and the following disclaimer in the documentation
 *    and/or other materials provided with the distribution.
 *
 * THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS"
 * AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE
 * IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE
 * ARE DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT HOLDER OR CONTRIBUTORS BE
 * LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR
 * CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF
 * SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS
 * INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN
 * CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE)
 * ARISING IN ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE
 * POSSIBILITY OF SUCH DAMAGE.
 */
#include "msys_sandbox_compat/inline_hook.h"
#include "detours/remote_disasm.h"
#include <string.h>

namespace msys_sandbox_compat {
namespace {
constexpr size_t absolute_jump_size = 14;

bool entry_displacement(uintptr_t from, uintptr_t to, int32_t &result) {
    const bool negative = to < from;
    const auto distance = negative ? from - to : to - from;
    if (distance > uintptr_t(INT32_MAX) + negative)
        return false;
    result = static_cast<int32_t>(to - from);
    return true;
}

void absolute_jump(unsigned char *out, uintptr_t address) {
    const unsigned char code[] = {0xff, 0x25, 0, 0, 0, 0};
    memcpy(out, code, sizeof(code));
    memcpy(out + sizeof(code), &address, sizeof(address));
}

size_t far_branch(const DetourX64Instruction &instruction, unsigned char *out) {
    using Flow = DetourX64Instruction::Flow;
    if (instruction.flow == Flow::call) {
        // CALL [RIP+2]; JMP +8; absolute target.
        const unsigned char code[] = {0xff, 0x15, 2, 0, 0, 0, 0xeb, 8};
        memcpy(out, code, sizeof(code));
        memcpy(out + sizeof(code), &instruction.branch_target, sizeof(instruction.branch_target));
        return sizeof(code) + sizeof(instruction.branch_target);
    }
    if (instruction.flow == Flow::conditional) {
        out[0] = 0x71 ^ instruction.condition;
        out[1] = absolute_jump_size;
        absolute_jump(out + 2, instruction.branch_target);
        return 2 + absolute_jump_size;
    }
    absolute_jump(out, instruction.branch_target);
    return absolute_jump_size;
}

bool padding(const unsigned char *bytes, size_t count) {
    if (*bytes != 0 && *bytes != 0x90 && *bytes != 0xcc)
        return false;
    for (size_t i = 1; i < count; ++i)
        if (bytes[i] != *bytes)
            return false;
    return true;
}
} // namespace

HookPlanError plan_inline_hook(const HookRequest &request, HookPlan &plan) {
    using Flow = DetourX64Instruction::Flow;
    plan = {};
    if (!request.source || request.source_size < hook_patch_bytes ||
        request.source_size > hook_source_bytes || !request.target || !request.handler ||
        !request.trampoline || request.target > UINTPTR_MAX - hook_source_bytes ||
        request.trampoline > UINTPTR_MAX - hook_trampoline_bytes)
        return HookPlanError::input;
    int32_t entry_offset = 0;
    if (!entry_displacement(request.target + hook_patch_bytes, request.handler, entry_offset))
        return HookPlanError::range;
    plan.patch[0] = 0xe9;
    memcpy(plan.patch + 1, &entry_offset, sizeof(entry_offset));

    size_t old_pos = 0, new_pos = 0, last_internal_target = 0;
    unsigned unchanged_boundaries = 0, internal_targets = 0;
    bool terminal = false;
    while (old_pos < hook_patch_bytes && !terminal) {
        DetourX64Instruction instruction;
        const auto source = request.source + old_pos;
        if (!relocate_detour_x64(source, request.source_size - old_pos, request.target + old_pos,
                                 request.trampoline + new_pos, instruction))
            return HookPlanError::instruction;

        const unsigned char *bytes = instruction.bytes;
        size_t size = instruction.relocated_length;
        unsigned char far_code[2 + absolute_jump_size];
        if (instruction.relative_branch) {
            if (instruction.operand_override)
                return HookPlanError::instruction;
            const auto address = instruction.branch_target;
            if (address >= request.target && address < request.target + hook_patch_bytes) {
                if (instruction.flow == Flow::call || new_pos != old_pos)
                    return HookPlanError::branch;
                const auto target = address - request.target;
                internal_targets |= 1u << target;
                if (last_internal_target < target)
                    last_internal_target = target;
                bytes = source;
                size = instruction.length;
            } else {
                if (instruction.flow == Flow::loop)
                    return HookPlanError::branch;
                terminal = instruction.flow == Flow::jump && old_pos >= last_internal_target;
                if (instruction.out_of_range) {
                    size = far_branch(instruction, far_code);
                    bytes = far_code;
                }
            }
        } else {
            if (instruction.out_of_range)
                return HookPlanError::range;
            terminal = instruction.flow == Flow::stop && old_pos >= last_internal_target;
        }

        if (old_pos < last_internal_target && size != instruction.length)
            return HookPlanError::branch;
        if (size > hook_trampoline_bytes - new_pos)
            return HookPlanError::capacity;
        if (old_pos == new_pos)
            unchanged_boundaries |= 1u << old_pos;
        memcpy(plan.trampoline + new_pos, bytes, size);
        old_pos += instruction.length;
        new_pos += size;
    }

    if (old_pos < hook_patch_bytes &&
        !padding(request.source + old_pos, hook_patch_bytes - old_pos))
        return HookPlanError::capacity;
    if (internal_targets & ~unchanged_boundaries)
        return HookPlanError::branch;
    if (!terminal) {
        if (absolute_jump_size > hook_trampoline_bytes - new_pos)
            return HookPlanError::capacity;
        absolute_jump(plan.trampoline + new_pos, request.target + old_pos);
    }
    plan.consumed = static_cast<uint8_t>(old_pos);
    return HookPlanError::none;
}

} // namespace msys_sandbox_compat
