#include "msys_sandbox_compat/identify.h"
#include "msys_sandbox_compat/pe_view.h"
#include <string.h>
#include <stdlib.h>

namespace msys_sandbox_compat {
namespace {

// Read through ntdll even for local SEC_IMAGE views: an RVA can cross an
// inaccessible section. Keep image parsing off guarded runtime thread stacks.
struct ImageReader {
    const NativeApi &api;
    HANDLE process;
    uintptr_t base;
    uint32_t size = 0;

    bool read(uint32_t rva, void *output, size_t bytes) const {
        if (size && (rva > size || bytes > size - rva))
            return false;
        SIZE_T received = 0;
        return api.read(process, reinterpret_cast<void *>(base + rva), output, bytes, &received) >=
                   0 &&
               received == bytes;
    }
    bool name(uint32_t rva, char (&text)[256]) const {
        if (rva >= size)
            return false;
        size_t count = size - rva < sizeof(text) ? size - rva : sizeof(text);
        if (read(rva, text, count)) {
            for (size_t i = 0; i < count; ++i)
                if (!text[i])
                    return i != 0;
            return false;
        }
        // Only names next to an unreadable section need individual reads.
        for (uint32_t i = 0; i < count; ++i) {
            if (!read(rva + i, text + i, 1))
                return false;
            if (!text[i])
                return i != 0;
        }
        return false;
    }

    NTSTATUS inspect(ImageRecord &image, bool scan_imports, bool check_launcher) {
        // Most images have both headers in the first kilobyte.
        BYTE headers[1024];
        bool have_prefix = read(0, headers, sizeof(headers));
        IMAGE_DOS_HEADER dos{};
        if (have_prefix)
            memcpy(&dos, headers, sizeof(dos));
        else if (!read(0, &dos, sizeof(dos)))
            return status_invalid_image;
        if (dos.e_magic != IMAGE_DOS_SIGNATURE || dos.e_lfanew < 0 || dos.e_lfanew > 0x100000)
            return status_invalid_image;
        auto pe_offset = static_cast<uint32_t>(dos.e_lfanew);
        IMAGE_NT_HEADERS64 pe{};
        if (have_prefix && pe_offset <= sizeof(headers) - sizeof(pe))
            memcpy(&pe, headers + pe_offset, sizeof(pe));
        else if (!read(pe_offset, &pe, sizeof(pe)))
            return status_invalid_image;
        if (pe.Signature != IMAGE_NT_SIGNATURE ||
            (pe.FileHeader.Machine != IMAGE_FILE_MACHINE_AMD64 &&
             pe.FileHeader.Machine != IMAGE_FILE_MACHINE_ARM64) ||
            pe.OptionalHeader.Magic != IMAGE_NT_OPTIONAL_HDR64_MAGIC)
            return status_invalid_image;
        size = pe.OptionalHeader.SizeOfImage;
        if (size < sizeof(pe) || pe_offset > size - sizeof(pe))
            return status_invalid_image;
        if (pe.FileHeader.Characteristics & IMAGE_FILE_DLL)
            return status_success;
        image = {size, pe.OptionalHeader.AddressOfEntryPoint,
                 (pe.OptionalHeader.DllCharacteristics & IMAGE_DLLCHARACTERISTICS_DYNAMIC_BASE) != 0,
                 RuntimeKind::native, pe.OptionalHeader.ImageBase};
        if (check_launcher) {
            const auto &directory = pe.OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT];
            IMAGE_EXPORT_DIRECTORY exports{};
            uint32_t first_name = 0;
            char marker[256];
            if (directory.Size >= sizeof(exports) &&
                read(directory.VirtualAddress, &exports, sizeof(exports)) && exports.NumberOfNames &&
                read(exports.AddressOfNames, &first_name, sizeof(first_name)) &&
                name(first_name, marker) && ascii_equal(marker, "msys_sandbox_compat_owns_children"))
                image.owns_child_preparation = true;
        }
        if (!scan_imports || image.owns_child_preparation)
            return status_success;
        const auto &imports = pe.OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT];
        if (imports.VirtualAddress > size || imports.Size > size - imports.VirtualAddress)
            return status_invalid_image;
        char text[256];
        for (uint32_t offset = 0; imports.Size - offset >= sizeof(IMAGE_IMPORT_DESCRIPTOR);
             offset += sizeof(IMAGE_IMPORT_DESCRIPTOR)) {
            IMAGE_IMPORT_DESCRIPTOR entry{};
            if (!read(imports.VirtualAddress + offset, &entry, sizeof(entry)))
                return status_invalid_image;
            if (!entry.Name)
                break;
            if (!name(entry.Name, text))
                return status_invalid_image;
            if (ascii_equal(text, "msys-2.0.dll")) {
                image.runtime = RuntimeKind::msys;
                return status_success;
            }
            if (ascii_equal(text, "cygwin1.dll")) {
                image.runtime = RuntimeKind::cygwin;
                return status_success;
            }
        }
        return status_success;
    }
};

} // namespace

NTSTATUS identify_executable(const NativeApi &api, HANDLE process, const void *base,
                             ImageRecord &image, bool scan_imports, bool check_launcher) {
    image.runtime = RuntimeKind::native;
    ImageReader reader{api, process, reinterpret_cast<uintptr_t>(base)};
    return reader.inspect(image, scan_imports, check_launcher);
}

NTSTATUS identify_process(const NativeApi &api, HANDLE process, ImageRecord &image) {
    image.runtime = RuntimeKind::native;
    PROCESS_BASIC_INFORMATION basic{};
    auto status = api.query_process(process, ProcessBasicInformation, &basic, sizeof(basic), nullptr);
    if (status < 0)
        return status;
    void *base = nullptr;
    status = api.read(process, reinterpret_cast<BYTE *>(basic.PebBaseAddress) + 0x10, &base,
                      sizeof(base), nullptr);
    if (status < 0)
        return status;
    return identify_executable(api, process, base, image);
}

NTSTATUS query_wow64_process(const NativeApi &api, HANDLE process, bool &wow64) {
    ULONG_PTR peb = 0;
    const auto status =
        api.query_process(process, ProcessWow64Information, &peb, sizeof(peb), nullptr);
    wow64 = status >= 0 && peb != 0;
    return status;
}
} // namespace msys_sandbox_compat
