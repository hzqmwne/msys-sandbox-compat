#include "target_image.h"
#include "host.h"
#include <psapi.h>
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

bool is_ntdll(HANDLE process, const void *address) {
    wchar_t path[MAX_PATH];
    const auto length = K32GetMappedFileNameW(process, const_cast<void *>(address), path, _countof(path));
    if (!length || length == _countof(path))
        return false;
    size_t start = length;
    while (start && path[start - 1] != L'\\')
        --start;
    return wide_equal(path + start, length - start, L"ntdll.dll", 9);
}

uintptr_t locate_ntdll(HANDLE process, uintptr_t hint) {
    if (hint && is_ntdll(process, reinterpret_cast<void *>(hint))) {
        MEMORY_BASIC_INFORMATION region{};
        if (VirtualQueryEx(process, reinterpret_cast<void *>(hint), &region, sizeof(region)) &&
            region.Type == MEM_IMAGE && reinterpret_cast<uintptr_t>(region.AllocationBase) == hint)
            return hint;
    }
    for (uintptr_t address = 0;;) {
        MEMORY_BASIC_INFORMATION region{};
        if (!VirtualQueryEx(process, reinterpret_cast<void *>(address), &region, sizeof(region)))
            return 0;
        if (region.Type == MEM_IMAGE && region.BaseAddress == region.AllocationBase &&
            is_ntdll(process, region.BaseAddress))
            return reinterpret_cast<uintptr_t>(region.BaseAddress);
        const auto next = reinterpret_cast<uintptr_t>(region.BaseAddress) + region.RegionSize;
        if (next <= address)
            return 0;
        address = next;
    }
}

std::vector<BYTE> snapshot_ntdll(HANDLE process, uintptr_t base) {
    alignas(IMAGE_NT_HEADERS64) BYTE headers[4096];
    check(ReadProcessMemory(process, reinterpret_cast<void *>(base), headers, sizeof(headers), nullptr) != FALSE,
          "read target ntdll headers");
    const auto pe = PeView(headers, sizeof(headers)).headers();
    if (!pe || pe->OptionalHeader.SizeOfImage < sizeof(headers) ||
        pe->OptionalHeader.SizeOfImage > 32 * 1024 * 1024)
        throw std::runtime_error("invalid target ntdll headers");

    std::vector<BYTE> mapped(pe->OptionalHeader.SizeOfImage);
    for (size_t offset = 0; offset < mapped.size();) {
        const auto address = base + offset;
        MEMORY_BASIC_INFORMATION region{};
        check(VirtualQueryEx(process, reinterpret_cast<void *>(address), &region, sizeof(region)) != 0,
              "query target ntdll region");
        const auto start = reinterpret_cast<uintptr_t>(region.BaseAddress);
        if (region.AllocationBase != reinterpret_cast<void *>(base) || address < start ||
            address - start >= region.RegionSize)
            throw std::runtime_error("inconsistent target ntdll mapping");
        const auto available = region.RegionSize - (address - start);
        const auto count = available < mapped.size() - offset ? available : mapped.size() - offset;
        if (region.State == MEM_COMMIT && !(region.Protect & (PAGE_GUARD | PAGE_NOACCESS)))
            check(ReadProcessMemory(process, reinterpret_cast<void *>(address),
                                    mapped.data() + offset, count, nullptr) != FALSE,
                  "read target ntdll region");
        offset += count;
    }
    return mapped;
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
    base_ = locate_ntdll(process, base_);
    if (!base_)
        throw std::runtime_error("target ntdll is not mapped");
    mapped_ = snapshot_ntdll(process, base_);
    abi_ = PeView(mapped_.data(), mapped_.size()).abi();
    // A hybrid x64-compatible process can use an ARM64EC agent even
    // when its main executable contains only x64 code.
    if (abi_ != ImageAbi::arm64 && abi_ != ImageAbi::arm64ec)
        throw std::runtime_error("unsupported target ntdll view on Arm");
}

uintptr_t TargetNtdll::entry(const char *name) const {
    if (mapped_.empty())
        return reinterpret_cast<uintptr_t>(GetProcAddress(local_, name));
    const auto rva = PeView(mapped_.data(), mapped_.size()).entry_rva(name, base_, abi_);
    return rva ? base_ + rva : 0;
}

} // namespace msys_sandbox_compat
