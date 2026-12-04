#include "msys_sandbox_compat/process_ntdll.h"

namespace msys_sandbox_compat {
namespace {
constexpr ULONG mapped_filename_information = 2;
struct ImageName {
    UNICODE_STRING name;
    wchar_t text[1024];
};

bool is_ntdll(const NativeApi &api, HANDLE process, const void *base, ImageName &buffer) {
    if (api.query_memory(process, base, mapped_filename_information, &buffer, sizeof(buffer),
                         nullptr) < 0)
        return false;
    const auto &name = buffer.name;
    const auto start = reinterpret_cast<uintptr_t>(name.Buffer);
    const auto first = reinterpret_cast<uintptr_t>(buffer.text);
    if (start < first || start - first > sizeof(buffer.text) ||
        name.Length > sizeof(buffer.text) - (start - first) ||
        name.Length % sizeof(wchar_t) || start % alignof(wchar_t))
        return false;
    const auto count = name.Length / sizeof(wchar_t);
    size_t last = count;
    while (last && name.Buffer[last - 1] != L'\\')
        --last;
    return wide_equal(name.Buffer + last, count - last, L"ntdll.dll", 9);
}

uintptr_t locate_ntdll(const NativeApi &api, HANDLE process, uintptr_t hint, ImageName &name) {
    MEMORY_BASIC_INFORMATION region{};
    if (hint && api.query_memory(process, reinterpret_cast<void *>(hint), 0, &region,
                                 sizeof(region), nullptr) >= 0 &&
        region.Type == MEM_IMAGE && reinterpret_cast<uintptr_t>(region.AllocationBase) == hint &&
        is_ntdll(api, process, region.AllocationBase, name))
        return hint;

    for (uintptr_t address = 0;;) {
        if (api.query_memory(process, reinterpret_cast<void *>(address), 0, &region,
                             sizeof(region), nullptr) < 0)
            return 0;
        if (region.Type == MEM_IMAGE && region.BaseAddress == region.AllocationBase &&
            is_ntdll(api, process, region.BaseAddress, name))
            return reinterpret_cast<uintptr_t>(region.BaseAddress);
        const auto next = reinterpret_cast<uintptr_t>(region.BaseAddress) + region.RegionSize;
        if (next <= address)
            return 0;
        address = next;
    }
}
} // namespace

NTSTATUS ProcessNtdll::open(HANDLE process, uintptr_t hint) {
    // Reuse scratch space for the mapped filename and the first PE page.
    constexpr size_t header_bytes = 4096;
    static_assert(sizeof(ImageName) <= header_bytes);
    NativeBuffer scratch(api_, header_bytes);
    if (!scratch)
        return status_unsuccessful;
    base_ = locate_ntdll(api_, process, hint, *scratch.as<ImageName>());
    if (!base_)
        return status_invalid_image;

    SIZE_T read = 0;
    auto status = api_.read(process, reinterpret_cast<void *>(base_), scratch.as<BYTE>(),
                            header_bytes, &read);
    if (status < 0 || read != header_bytes)
        return status < 0 ? status : status_invalid_image;
    const auto pe = PeView(scratch.as<BYTE>(), header_bytes).headers();
    if (!pe || pe->OptionalHeader.SizeOfImage < header_bytes ||
        pe->OptionalHeader.SizeOfImage > 32 * 1024 * 1024)
        return status_invalid_image;

    size_ = pe->OptionalHeader.SizeOfImage;
    if (!image_.allocate(size_))
        return status_unsuccessful;
    for (size_t offset = 0; offset < size_;) {
        const auto address = base_ + offset;
        MEMORY_BASIC_INFORMATION region{};
        status = api_.query_memory(process, reinterpret_cast<void *>(address), 0,
                                   &region, sizeof(region), nullptr);
        if (status < 0)
            return status;
        const auto start = reinterpret_cast<uintptr_t>(region.BaseAddress);
        if (region.AllocationBase != reinterpret_cast<void *>(base_) ||
            address < start || address - start >= region.RegionSize)
            return status_invalid_image;
        const auto remaining = region.RegionSize - (address - start);
        const auto count = remaining < size_ - offset ? remaining : size_ - offset;
        if (region.State == MEM_COMMIT && !(region.Protect & (PAGE_GUARD | PAGE_NOACCESS))) {
            status = api_.read(process, reinterpret_cast<void *>(address),
                               image_.as<BYTE>() + offset, count, &read);
            if (status < 0 || read != count)
                return status < 0 ? status : status_invalid_image;
        }
        offset += count;
    }
    abi_ = PeView(image_.as<BYTE>(), size_).abi();
    return abi_ == ImageAbi::arm64 || abi_ == ImageAbi::arm64ec ? status_success : status_not_supported;
}

uintptr_t ProcessNtdll::entry(const char *name, ImageAbi instructions) const {
    const auto rva = PeView(image_.as<BYTE>(), size_).entry_rva(name, base_, instructions);
    return rva ? base_ + rva : 0;
}
} // namespace msys_sandbox_compat
