#pragma once

#include <stddef.h>
#include <stdint.h>

namespace msys_sandbox_compat {

// The byte buffer is local. Both addresses describe the target process.
struct DetourX64Instruction {
    enum class Flow { next, call, jump, conditional, loop, stop };

    unsigned char bytes[32];
    size_t length;
    size_t relocated_length;
    uintptr_t branch_target;
    Flow flow;
    unsigned char condition;
    unsigned char branch_offset;
    unsigned char branch_width;
    bool relative_branch;
    bool operand_override;
    bool out_of_range;
};

bool relocate_detour_x64(const unsigned char *source, size_t available, uintptr_t source_address,
                         uintptr_t destination_address, DetourX64Instruction &result);

struct DetourArm64Instruction {
    // The largest supported expansion is four move instructions, a condition and a branch.
    uint32_t words[6];
    size_t size;
    uintptr_t branch_target;
};

bool relocate_detour_arm64(uint32_t source, uintptr_t source_address,
                          uintptr_t destination_address, DetourArm64Instruction &result);

} // namespace msys_sandbox_compat
