#pragma once

#include <windows.h>
#include <stddef.h>
#include <stdint.h>

namespace msys_sandbox_compat {

enum class ImageAbi : uint8_t { unknown, x64, arm64, arm64ec };

inline unsigned char ascii_lower(unsigned char value) {
    return value >= 'A' && value <= 'Z' ? value + ('a' - 'A') : value;
}

inline bool ascii_equal(const char *left, const char *right) {
    while (*left && *right) {
        if (ascii_lower(*left++) != ascii_lower(*right++))
            return false;
    }
    return *left == *right;
}

inline wchar_t wide_lower(wchar_t value) {
    return value >= L'A' && value <= L'Z' ? value + (L'a' - L'A') : value;
}

inline bool wide_equal(const wchar_t *left, size_t left_size, const wchar_t *right,
                       size_t right_size) {
    if (left_size != right_size)
        return false;
    for (size_t index = 0; index < left_size; ++index) {
        if (wide_lower(left[index]) != wide_lower(right[index]))
            return false;
    }
    return true;
}

// Bounds-checked view of an image-layout PE (not raw-file offsets). The same
// parser is used by runtime validation, payload mapping and injection.
class PeView {
  public:
    PeView(const void *base, size_t extent)
        : base_(static_cast<const unsigned char *>(base)), extent_(extent) {}

    const IMAGE_NT_HEADERS64 *headers() const {
        auto dos = at<IMAGE_DOS_HEADER>(0);
        if (!dos || dos->e_magic != IMAGE_DOS_SIGNATURE || dos->e_lfanew < 0)
            return nullptr;
        auto pe = at<IMAGE_NT_HEADERS64>(static_cast<size_t>(dos->e_lfanew));
        if (!pe || pe->Signature != IMAGE_NT_SIGNATURE ||
            (pe->FileHeader.Machine != IMAGE_FILE_MACHINE_AMD64 &&
             pe->FileHeader.Machine != IMAGE_FILE_MACHINE_ARM64) ||
            pe->OptionalHeader.Magic != IMAGE_NT_OPTIONAL_HDR64_MAGIC)
            return nullptr;
        return pe;
    }

    template <class T> const T *at(size_t offset, size_t count = 1) const {
        if (offset > extent_ || count > (extent_ - offset) / sizeof(T))
            return nullptr;
        return reinterpret_cast<const T *>(base_ + offset);
    }

    const IMAGE_SECTION_HEADER *sections(const IMAGE_NT_HEADERS64 &pe) const {
        if (pe.FileHeader.SizeOfOptionalHeader < sizeof(pe.OptionalHeader))
            return nullptr;
        const auto offset = reinterpret_cast<const unsigned char *>(&pe.OptionalHeader) - base_;
        return at<IMAGE_SECTION_HEADER>(offset + pe.FileHeader.SizeOfOptionalHeader,
                                        pe.FileHeader.NumberOfSections);
    }

    const char *string_at(size_t rva) const {
        auto text = at<char>(rva);
        if (!text)
            return nullptr;
        for (size_t index = rva; index < extent_; ++index)
            if (!base_[index])
                return text;
        return nullptr;
    }

    uint32_t exported_rva(const char *wanted) const {
        auto pe = headers();
        if (!pe || pe->OptionalHeader.NumberOfRvaAndSizes <= IMAGE_DIRECTORY_ENTRY_EXPORT)
            return 0;
        const auto &directory = pe->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT];
        auto exports = at<IMAGE_EXPORT_DIRECTORY>(directory.VirtualAddress);
        if (!directory.Size || !exports)
            return 0;
        auto names = at<DWORD>(exports->AddressOfNames, exports->NumberOfNames);
        auto ordinals = at<WORD>(exports->AddressOfNameOrdinals, exports->NumberOfNames);
        auto functions = at<DWORD>(exports->AddressOfFunctions, exports->NumberOfFunctions);
        if (!names || !ordinals || !functions)
            return 0;
        for (DWORD index = 0; index < exports->NumberOfNames; ++index) {
            auto name = string_at(names[index]);
            if (name && ascii_equal(name, wanted) && ordinals[index] < exports->NumberOfFunctions) {
                auto rva = functions[ordinals[index]];
                // Forwarded exports are strings, not executable entry points.
                if (rva >= directory.VirtualAddress &&
                    rva - directory.VirtualAddress < directory.Size)
                    return 0;
                return at<unsigned char>(rva) ? rva : 0;
            }
        }
        return 0;
    }

    ImageAbi abi() const {
        const auto pe = headers();
        if (!pe)
            return ImageAbi::unknown;
        if (pe->FileHeader.Machine == IMAGE_FILE_MACHINE_ARM64)
            return ImageAbi::arm64;
        return hybrid_pointer(*pe) ? ImageAbi::arm64ec : ImageAbi::x64;
    }

    ImageAbi code_at(uint32_t rva, uintptr_t address) const {
        const auto pe = headers();
        if (!pe || !rva || !at<unsigned char>(rva))
            return ImageAbi::unknown;
        const auto data = hybrid(*pe, address);
        if (!data)
            return hybrid_pointer(*pe) ? ImageAbi::unknown : abi();
        const auto ranges = at<CodeRange>(data->code_map, data->code_count);
        for (DWORD i = 0; ranges && i < data->code_count; ++i) {
            const DWORD start = ranges[i].start_and_type & ~3u;
            if (rva >= start && rva - start < ranges[i].size) {
                constexpr ImageAbi types[] = {ImageAbi::arm64, ImageAbi::arm64ec,
                                              ImageAbi::x64, ImageAbi::unknown};
                return types[ranges[i].start_and_type & 3u];
            }
        }
        return ImageAbi::unknown;
    }

    uint32_t entry_rva(const char *name, uintptr_t address, ImageAbi instructions) const {
        const auto exported = exported_rva(name);
        if (!exported || instructions == ImageAbi::unknown)
            return 0;
        const auto code = code_at(exported, address);
        if (code == instructions)
            return exported;
        if (code != ImageAbi::x64 || instructions != ImageAbi::arm64ec)
            return 0;
        const auto pe = headers();
        const auto data = hybrid(*pe, address);
        if (!data)
            return 0;
        const auto redirects = at<Redirection>(data->redirects, data->redirect_count);
        for (DWORD i = 0; redirects && i < data->redirect_count; ++i) {
            const auto &entry = redirects[i];
            if (entry.source == exported)
                return code_at(entry.destination, address) == instructions ? entry.destination : 0;
        }
        return 0;
    }

    IMAGE_DATA_DIRECTORY arm64ec_unwind(uintptr_t address) const {
        const auto pe = headers();
        const auto data = pe ? hybrid(*pe, address) : nullptr;
        if (!data || !data->unwind_rva || !data->unwind_size ||
            !at<unsigned char>(data->unwind_rva, data->unwind_size))
            return {};
        return {data->unwind_rva, data->unwind_size};
    }

  private:
    // Layout from llvm/Object/COFF.h, chpe_metadata and associated entries.
    struct HybridMetadata {
        DWORD version, code_map, code_count, entry_points, redirects;
        DWORD dispatch_fields[7];
        DWORD entry_count, redirect_count;
        DWORD get_x64_information, set_x64_information, unwind_rva, unwind_size;
    };
    struct CodeRange { DWORD start_and_type, size; };
    struct Redirection { DWORD source, destination; };

    uint64_t hybrid_pointer(const IMAGE_NT_HEADERS64 &pe) const {
        constexpr size_t offset = offsetof(IMAGE_LOAD_CONFIG_DIRECTORY64, CHPEMetadataPointer);
        if (pe.OptionalHeader.NumberOfRvaAndSizes <= IMAGE_DIRECTORY_ENTRY_LOAD_CONFIG)
            return 0;
        const auto &dir = pe.OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_LOAD_CONFIG];
        constexpr size_t needed = offset + sizeof(uint64_t);
        if (!dir.VirtualAddress || dir.Size < needed || !at<unsigned char>(dir.VirtualAddress, needed))
            return 0;
        const auto size = at<DWORD>(dir.VirtualAddress);
        if (!size || *size < needed)
            return 0;
        return *at<uint64_t>(static_cast<size_t>(dir.VirtualAddress) + offset);
    }

    const HybridMetadata *hybrid(const IMAGE_NT_HEADERS64 &pe, uintptr_t address) const {
        const auto pointer = hybrid_pointer(pe);
        if (!pointer)
            return nullptr;
        const auto preferred = pe.OptionalHeader.ImageBase;
        auto relative = [&](uint64_t base) -> const HybridMetadata * {
            if (pointer < base || pointer - base >= extent_)
                return nullptr;
            const auto data = at<HybridMetadata>(static_cast<size_t>(pointer - base));
            return data && data->version ? data : nullptr;
        };
        if (const auto data = relative(address))
            return data;
        return relative(preferred);
    }

    const unsigned char *base_;
    size_t extent_;
};

} // namespace msys_sandbox_compat
