#include "msys_sandbox_compat/agent_payload.h"
#include <string.h>

namespace msys_sandbox_compat {

size_t agent_image_size(const BYTE *raw, size_t size) {
    const auto pe = PeView(raw, size).headers();
    return pe && pe->OptionalHeader.SizeOfImage <= max_agent_image_size
               ? pe->OptionalHeader.SizeOfImage : 0;
}

const char *map_agent_image(const BYTE *raw, size_t raw_size, BYTE *mapped, size_t mapped_size,
                            uint32_t required_hooks, ImageAbi abi, AgentLayout &result,
                            bool verify_contract) {
    const PeView file(raw, raw_size);
    const auto pe = file.headers();
    if (!pe)
        return "agent PE headers";
    const auto &header = pe->OptionalHeader;
    if (verify_contract) {
        const auto &directories = header.DataDirectory;
        if (!(pe->FileHeader.Characteristics & IMAGE_FILE_DLL) ||
            header.NumberOfRvaAndSizes < IMAGE_NUMBEROF_DIRECTORY_ENTRIES ||
            header.AddressOfEntryPoint || directories[IMAGE_DIRECTORY_ENTRY_IMPORT].Size ||
            directories[IMAGE_DIRECTORY_ENTRY_DELAY_IMPORT].Size ||
            directories[IMAGE_DIRECTORY_ENTRY_TLS].Size)
            return "agent DLL must have no entry point, imports or TLS";
    }
    if (!mapped_size || mapped_size > max_agent_image_size || mapped_size != header.SizeOfImage ||
        !header.SizeOfHeaders || header.SizeOfHeaders > raw_size || header.SizeOfHeaders > mapped_size)
        return "agent DLL header and image sizes";
    const auto sections = PeView(raw, header.SizeOfHeaders).sections(*pe);
    if (!sections || !pe->FileHeader.NumberOfSections)
        return "agent DLL section table";

    memcpy(mapped, raw, header.SizeOfHeaders);
    for (WORD i = 0; i < pe->FileHeader.NumberOfSections; ++i) {
        const auto &section = sections[i];
        const auto rva = section.VirtualAddress;
        const auto offset = section.PointerToRawData;
        const auto size = section.SizeOfRawData;
        if (rva < header.SizeOfHeaders || rva > mapped_size ||
            section.Misc.VirtualSize > mapped_size - rva || size > mapped_size - rva ||
            offset > raw_size || size > raw_size - offset)
            return "agent DLL section range";
        if (size)
            memcpy(mapped + rva, raw + offset, size);
    }

    const PeView image(mapped, mapped_size);
    if (verify_contract) {
        if (abi == ImageAbi::unknown || image.abi() != abi)
            return "agent DLL ABI does not match the target";
        const auto state_abi = image.at<uint32_t>(image.exported_rva("g_agent_abi"));
        if (!state_abi || *state_abi != agent_abi)
            return "agent state version";
    }
    result = {};
    result.state = image.exported_rva("g_agent_state");
    result.thunks = image.exported_rva("g_agent_thunks");
    result.stack_probe = image.exported_rva("g_native_chkstk");
    if (result.state < header.SizeOfHeaders || !image.at<AgentState>(result.state) ||
        result.thunks < header.SizeOfHeaders ||
        !image.at<BYTE>(result.thunks, hook_count * hook_trampoline_bytes) ||
        result.stack_probe < header.SizeOfHeaders || !image.at<uintptr_t>(result.stack_probe))
        return "agent DLL data export ranges";
    if (abi == ImageAbi::arm64ec) {
        result.native_calls = image.exported_rva("g_agent_native_calls");
        if (result.native_calls < header.SizeOfHeaders || !image.at<AgentNativeCalls>(result.native_calls))
            return "agent DLL native call targets";
    }

    const char *missing = nullptr;
    NativeApi unused{};
    visit_hooks(unused, [&](HookId id, const char *name, const auto &) {
        if (required_hooks & bit(id)) {
            const auto rva = image.entry_rva(name, header.ImageBase, abi);
            if (!rva && !missing)
                missing = name;
            result.entries[static_cast<size_t>(id)] = rva;
        }
    });
    if (missing)
        return missing;
    auto &startup = result.entries[static_cast<size_t>(HookId::startup)];
    startup = image.entry_rva("start_agent", header.ImageBase, abi);
    return startup ? nullptr : "agent DLL missing startup export";
}

const char *relocate_agent_image(BYTE *mapped, size_t size, uintptr_t base) {
    const PeView image(mapped, size);
    const auto pe = image.headers();
    if (!pe)
        return "agent DLL relocation headers";
    const auto &header = pe->OptionalHeader;
    const auto &directory = header.DataDirectory[IMAGE_DIRECTORY_ENTRY_BASERELOC];
    if (!directory.Size)
        return nullptr;
    if (!directory.VirtualAddress || !image.at<BYTE>(directory.VirtualAddress, directory.Size))
        return "agent DLL relocation directory range";
    const auto delta = base - header.ImageBase;
    const size_t rva = directory.VirtualAddress;
    const size_t bytes = directory.Size;
    for (size_t used = 0; used < bytes;) {
        const auto block = image.at<IMAGE_BASE_RELOCATION>(rva + used);
        if (!block || block->SizeOfBlock < sizeof(*block) || block->SizeOfBlock > bytes - used ||
            (block->SizeOfBlock - sizeof(*block)) % sizeof(WORD))
            return "agent DLL relocation block";
        const auto count = (block->SizeOfBlock - sizeof(*block)) / sizeof(WORD);
        const auto fixups = image.at<WORD>(rva + used + sizeof(*block), count);
        const size_t page = block->VirtualAddress;
        used += block->SizeOfBlock;
        for (size_t i = 0; i < count; ++i) {
            const WORD entry = fixups[i];
            const auto type = entry >> 12;
            if (type == IMAGE_REL_BASED_ABSOLUTE)
                continue;
            const auto target = page + (entry & 0xfff);
            if (type != IMAGE_REL_BASED_DIR64 || target < header.SizeOfHeaders ||
                !image.at<uint64_t>(target))
                return "agent DLL relocation type or target";
            uint64_t value;
            memcpy(&value, mapped + target, sizeof(value));
            value += delta;
            memcpy(mapped + target, &value, sizeof(value));
        }
    }
    return nullptr;
}
} // namespace msys_sandbox_compat
