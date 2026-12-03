#include "target_image.h"
#include "host.h"
#include <stdexcept>

namespace msys_sandbox_compat {
namespace {
USHORT native_host() {
    static const auto machine = [] {
        USHORT host = 0, guest = 0;
        check(IsWow64Process2(GetCurrentProcess(), &guest, &host) != FALSE, "identify native host");
        return host;
    }();
    return machine;
}

}

TargetNtdll::TargetNtdll(HANDLE process)
    : local_(GetModuleHandleW(L"ntdll.dll")), base_(reinterpret_cast<uintptr_t>(local_)) {
    const auto host = native_host();
    // Native x64 keeps the existing KnownDll fast path. On Arm, the same
    // address can identify different ABI views in the parent and child.
    if (host == IMAGE_FILE_MACHINE_AMD64)
        return;
    if (host != IMAGE_FILE_MACHINE_ARM64)
        throw std::runtime_error("unsupported native host");
    native_.allocate = reinterpret_cast<AllocateMemory>(GetProcAddress(local_, "NtAllocateVirtualMemory"));
    native_.free = reinterpret_cast<FreeMemory>(GetProcAddress(local_, "NtFreeVirtualMemory"));
    native_.read = reinterpret_cast<ReadMemory>(GetProcAddress(local_, "NtReadVirtualMemory"));
    native_.query_memory = reinterpret_cast<QueryMemory>(GetProcAddress(local_, "NtQueryVirtualMemory"));
    if (!native_.allocate || !native_.free || !native_.read || !native_.query_memory)
        throw std::runtime_error("could not resolve target image query APIs");
    check_nt(mapped_.open(process, base_), "read target ntdll");
    abi_ = mapped_.abi();
    base_ = mapped_.base();
}

uintptr_t TargetNtdll::entry(const char *name) const {
    if (abi_ == ImageAbi::x64)
        return reinterpret_cast<uintptr_t>(GetProcAddress(local_, name));
    return mapped_.entry(name);
}

} // namespace msys_sandbox_compat
