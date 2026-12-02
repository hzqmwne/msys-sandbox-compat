#include <windows.h>
#include <memoryapi.h>
#include <cstdio>
#include <cstring>
#include "msys_sandbox_compat/inline_hook.h"

namespace msys_sandbox_compat {
HookPlanError plan_arm64_inline_hook(const HookRequest &request, HookPlan &plan);
}
using namespace msys_sandbox_compat;

namespace {
constexpr DWORD extent = 4096;
constexpr DWORD handler_offset = 0x40;
constexpr DWORD trampoline_offset = 0x80;
constexpr uint32_t original[] = {0x528000e0, 0xd65f03c0}; // mov w0, #7; ret
constexpr uint32_t handler[] = {0x52800160, 0xd65f03c0};  // mov w0, #11; ret

bool protect(void *code, DWORD permission) {
    DWORD old = 0;
    return VirtualProtect(code, extent, permission, &old) != FALSE;
}

int exercise(BYTE *code) {
    auto replacement = code + handler_offset;
    auto trampoline = code + trampoline_offset;
    std::memcpy(code, original, sizeof(original));
    std::memcpy(replacement, handler, sizeof(handler));
    const HookRequest request{reinterpret_cast<uintptr_t>(code),
                              reinterpret_cast<uintptr_t>(replacement),
                              reinterpret_cast<uintptr_t>(trampoline), code, sizeof(original),
                              HookInstructionSet::arm64};
    HookPlan plan{};
    if (plan_arm64_inline_hook(request, plan) != HookPlanError::none || plan.consumed != 4)
        return 3;
    std::memcpy(trampoline, plan.trampoline, sizeof(plan.trampoline));
    auto execute = [&] {
        return protect(code, PAGE_EXECUTE_READ) && FlushInstructionCache(GetCurrentProcess(), code, extent);
    };
    using Function = int (*)();
    auto target = reinterpret_cast<Function>(code);
    auto original_call = reinterpret_cast<Function>(trampoline);
    if (!execute() || target() != 7)
        return 4;
    if (!protect(code, PAGE_READWRITE))
        return 5;
    const auto size = hook_patch_size(request.instructions);
    std::memcpy(code, plan.patch, size);
    if (!execute() || target() != 11 || original_call() != 7)
        return 6;
    if (!protect(code, PAGE_READWRITE))
        return 7;
    std::memcpy(code, original, size);
    return execute() && target() == 7 ? 0 : 8;
}
}

int main() {
#if defined(_M_ARM64EC)
    constexpr char abi[] = "arm64ec";
    MEM_EXTENDED_PARAMETER parameter{};
    parameter.Type = MemExtendedParameterAttributeFlags;
    parameter.ULong64 = MEM_EXTENDED_PARAMETER_EC_CODE;
    auto code = static_cast<BYTE *>(VirtualAlloc2(GetCurrentProcess(), nullptr, extent,
        MEM_RESERVE, PAGE_EXECUTE_READ | PAGE_TARGETS_INVALID, &parameter, 1));
    if (code && !VirtualAlloc(code, extent, MEM_COMMIT, PAGE_READWRITE)) {
        std::fprintf(stderr, "Commit failed: %lu\n", GetLastError());
        VirtualFree(code, 0, MEM_RELEASE);
        return 2;
    }
#elif defined(_M_ARM64)
    constexpr char abi[] = "arm64";
    auto code = static_cast<BYTE *>(VirtualAlloc(nullptr, extent, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE));
#else
#error This fixture requires ARM64 or ARM64EC.
#endif
    if (!code) {
        std::fprintf(stderr, "Allocation failed: %lu\n", GetLastError());
        return 2;
    }
    const int status = exercise(code);
    VirtualFree(code, 0, MEM_RELEASE);
    if (!status)
        std::printf("PLANNER-PASS abi=%s original=7 hooked=11 trampoline=7 restored=7\n", abi);
    return status;
}
