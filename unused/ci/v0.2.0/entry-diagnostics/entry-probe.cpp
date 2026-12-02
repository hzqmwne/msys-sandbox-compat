#include <windows.h>
#include <winternl.h>
#include <psapi.h>
#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <cwchar>
#include <vector>

extern "C" NTSYSAPI NTSTATUS NTAPI NtMapViewOfSection(HANDLE, HANDLE, PVOID *, ULONG_PTR, SIZE_T,
                                                     PLARGE_INTEGER, PSIZE_T, ULONG, ULONG, ULONG);

namespace {
#if defined(_M_ARM64EC)
constexpr char compiler_abi[] = "arm64ec";
#elif defined(_M_ARM64)
constexpr char compiler_abi[] = "arm64";
#else
constexpr char compiler_abi[] = "x64";
#endif

constexpr const char *entries[] = {
    "LdrInitializeThunk", "NtCreateDirectoryObject", "NtCreateSection", "NtCreateMutant",
    "NtCreateSymbolicLinkObject", "NtCreateNamedPipeFile", "NtMapViewOfSection",
    "NtCreateUserProcess", "NtSetInformationToken", "NtSetSecurityObject", "NtCreateEvent",
};

// The fields used below follow llvm/Object/COFF.h's chpe_* structures.
struct HybridMetadata {
    DWORD version, code_map, code_count, entry_points, redirects;
    DWORD dispatch_fields[7];
    DWORD entry_count, redirect_count;
};
struct CodeRange { DWORD start_and_type, length; };
struct Redirection { DWORD source, destination; };

struct Image {
    uintptr_t base = 0;
    IMAGE_NT_HEADERS64 header{};
    std::vector<BYTE> mapped;

    template <typename T> const T *at(size_t rva, size_t count = 1) const {
        if (rva > mapped.size() || count > (mapped.size() - rva) / sizeof(T))
            return nullptr;
        return reinterpret_cast<const T *>(mapped.data() + rva);
    }

    bool open(HANDLE process, uintptr_t address, bool copy) {
        IMAGE_DOS_HEADER dos{};
        if (!ReadProcessMemory(process, reinterpret_cast<void *>(address), &dos, sizeof(dos), nullptr) ||
            dos.e_magic != IMAGE_DOS_SIGNATURE || dos.e_lfanew < 0 || dos.e_lfanew > 4096 ||
            !ReadProcessMemory(process, reinterpret_cast<void *>(address + dos.e_lfanew),
                               &header, sizeof(header), nullptr) ||
            header.Signature != IMAGE_NT_SIGNATURE || header.OptionalHeader.Magic != IMAGE_NT_OPTIONAL_HDR64_MAGIC ||
            header.OptionalHeader.NumberOfRvaAndSizes < IMAGE_NUMBEROF_DIRECTORY_ENTRIES)
            return false;
        base = address;
        const auto size = header.OptionalHeader.SizeOfImage;
        if (!size || size > 32 * 1024 * 1024)
            return false;
        if (copy) {
            mapped.resize(size);
            for (size_t offset = 0; offset < size;) {
                MEMORY_BASIC_INFORMATION region{};
                if (!VirtualQueryEx(process, reinterpret_cast<void *>(base + offset), &region, sizeof(region)))
                    return false;
                const auto bytes = (std::min)(size - offset, region.RegionSize);
                if (!bytes)
                    return false;
                // Uncommitted or inaccessible image padding is left zero.
                if (region.State == MEM_COMMIT && !(region.Protect & (PAGE_NOACCESS | PAGE_GUARD)) &&
                    !ReadProcessMemory(process, reinterpret_cast<void *>(base + offset),
                                       mapped.data() + offset, bytes, nullptr))
                    return false;
                offset += bytes;
            }
        }
        return true;
    }

    uintptr_t hybrid_pointer(HANDLE process) const {
        constexpr auto offset = offsetof(IMAGE_LOAD_CONFIG_DIRECTORY64, CHPEMetadataPointer);
        const auto &dir = header.OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_LOAD_CONFIG];
        DWORD declared_size = 0;
        uintptr_t pointer = 0;
        if (dir.VirtualAddress && dir.Size >= offset + sizeof(pointer) &&
            ReadProcessMemory(process, reinterpret_cast<void *>(base + dir.VirtualAddress),
                              &declared_size, sizeof(declared_size), nullptr) &&
            declared_size >= offset + sizeof(pointer))
            ReadProcessMemory(process, reinterpret_cast<void *>(base + dir.VirtualAddress + offset),
                              &pointer, sizeof(pointer), nullptr);
        return pointer;
    }

    const HybridMetadata *hybrid(HANDLE process) const {
        const auto pointer = hybrid_pointer(process);
        const auto preferred = header.OptionalHeader.ImageBase;
        if (pointer >= base && pointer - base < mapped.size())
            return at<HybridMetadata>(pointer - base);
        if (pointer >= preferred && pointer - preferred < mapped.size())
            return at<HybridMetadata>(pointer - preferred);
        return nullptr;
    }

    DWORD exported(const char *name) const {
        const auto &dir = header.OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT];
        const auto table = at<IMAGE_EXPORT_DIRECTORY>(dir.VirtualAddress);
        if (!dir.VirtualAddress || !table)
            return 0;
        const auto names = at<DWORD>(table->AddressOfNames, table->NumberOfNames);
        const auto ordinals = at<WORD>(table->AddressOfNameOrdinals, table->NumberOfNames);
        const auto functions = at<DWORD>(table->AddressOfFunctions, table->NumberOfFunctions);
        if (!names || !ordinals || !functions)
            return 0;
        const size_t length = std::strlen(name) + 1;
        for (DWORD index = 0; index < table->NumberOfNames; ++index) {
            const auto candidate = at<char>(names[index], length);
            if (candidate && std::memcmp(candidate, name, length) == 0 &&
                ordinals[index] < table->NumberOfFunctions)
                return functions[ordinals[index]];
        }
        return 0;
    }
};

const char *code_type(const Image &image, const HybridMetadata *hybrid, DWORD rva) {
    if (!rva)
        return "none";
    if (hybrid) {
        const auto ranges = image.at<CodeRange>(hybrid->code_map, hybrid->code_count);
        for (DWORD i = 0; ranges && i < hybrid->code_count; ++i) {
            const DWORD start = ranges[i].start_and_type & ~3u;
            if (rva >= start && rva - start < ranges[i].length) {
                constexpr const char *types[] = {"arm64", "arm64ec", "x64", "unknown"};
                return types[ranges[i].start_and_type & 3u];
            }
        }
        return "unmapped-code-type";
    }
    return image.header.FileHeader.Machine == IMAGE_FILE_MACHINE_ARM64 ? "arm64" : "x64";
}

DWORD redirect(const Image &image, const HybridMetadata *hybrid, DWORD rva) {
    if (hybrid) {
        const auto table = image.at<Redirection>(hybrid->redirects, hybrid->redirect_count);
        for (DWORD i = 0; table && i < hybrid->redirect_count; ++i)
            if (table[i].source == rva)
                return table[i].destination;
    }
    return 0;
}

DWORD ffs_target(const Image &image, DWORD rva) {
    constexpr BYTE prefix[] = {0x48, 0x8b, 0xc4, 0x48, 0x89, 0x58, 0x20, 0x55, 0x5d, 0xe9};
    const auto code = image.at<BYTE>(rva, sizeof(prefix) + sizeof(int32_t));
    if (!rva || !code || std::memcmp(code, prefix, sizeof(prefix)) != 0)
        return 0;
    int32_t displacement = 0;
    std::memcpy(&displacement, code + sizeof(prefix), sizeof(displacement));
    const auto target = static_cast<int64_t>(rva) + static_cast<int64_t>(sizeof(prefix) + sizeof(displacement)) +
                        displacement;
    return target > 0 && static_cast<uint64_t>(target) < image.mapped.size() ? static_cast<DWORD>(target) : 0;
}

void print_entry(const Image &image, const HybridMetadata *hybrid, const char *name, DWORD rva) {
    const auto redirection = redirect(image, hybrid, rva);
    const auto ffs = ffs_target(image, rva);
    std::printf("entry %s rva=%08lx type=%s redirect=%08lx redirect_type=%s ffs=%08lx ffs_type=%s bytes=",
                name, rva, code_type(image, hybrid, rva), redirection, code_type(image, hybrid, redirection),
                ffs, code_type(image, hybrid, ffs));
    if (const auto bytes = image.at<BYTE>(rva, 16); rva && bytes)
        for (size_t i = 0; i < 16; ++i)
            std::printf("%02x", static_cast<unsigned>(bytes[i]));
    std::puts("");
}

std::array<uintptr_t, 2> find_images(HANDLE process, const wchar_t *target) {
    std::array<uintptr_t, 2> result{};
    for (uintptr_t next = 0;;) {
        MEMORY_BASIC_INFORMATION region{};
        if (!VirtualQueryEx(process, reinterpret_cast<void *>(next), &region, sizeof(region)))
            break;
        if (region.Type == MEM_IMAGE && region.BaseAddress == region.AllocationBase) {
            wchar_t path[1024]{};
            if (K32GetMappedFileNameW(process, region.AllocationBase, path, _countof(path))) {
                const auto slash = std::wcsrchr(path, L'\\');
                const auto name = slash ? slash + 1 : path;
                if (!_wcsicmp(name, L"ntdll.dll"))
                    result[0] = reinterpret_cast<uintptr_t>(region.AllocationBase);
                if (!_wcsicmp(name, target))
                    result[1] = reinterpret_cast<uintptr_t>(region.AllocationBase);
            }
            if (result[0] && result[1])
                break;
        }
        const auto after = reinterpret_cast<uintptr_t>(region.BaseAddress) + region.RegionSize;
        if (after <= next)
            break;
        next = after;
    }
    return result;
}

bool inspect_child(const PROCESS_INFORMATION &child, const wchar_t *file) {
    USHORT guest = 0, host = 0;
    PROCESS_MACHINE_INFORMATION machine{};
    const BOOL wow = IsWow64Process2(child.hProcess, &guest, &host);
    const BOOL info = GetProcessInformation(child.hProcess, ProcessMachineTypeInfo, &machine, sizeof(machine));
    CONTEXT context{};
    context.ContextFlags = CONTEXT_CONTROL;
    const BOOL got_context = GetThreadContext(child.hThread, &context);
    // ARM64EC uses the AMD64 layout of CONTEXT.
#if defined(_M_ARM64) && !defined(_M_ARM64EC)
    const auto pc = context.Pc;
#else
    const auto pc = context.Rip;
#endif
    const auto slash = std::wcsrchr(file, L'\\');
    const auto images = find_images(child.hProcess, slash ? slash + 1 : file);
    std::printf("parent=%s wow_ok=%d guest=%04x host=%04x machine_ok=%d process_machine=%04x "
                "context_ok=%d pc=%016llx ntdll=%016llx image=%016llx\n",
                compiler_abi, wow, guest, host, info, machine.ProcessMachine, got_context,
                static_cast<unsigned long long>(pc), static_cast<unsigned long long>(images[0]),
                static_cast<unsigned long long>(images[1]));
    Image ntdll, exe;
    if (!images[0] || !images[1] || !ntdll.open(child.hProcess, images[0], true) ||
        !exe.open(child.hProcess, images[1], false))
        return false;
    const auto hybrid = ntdll.hybrid(child.hProcess);
    std::printf("image_machine=%04x image_chpe=%d ntdll_machine=%04x ntdll_chpe=%d\n",
                exe.header.FileHeader.Machine, exe.hybrid_pointer(child.hProcess) != 0,
                ntdll.header.FileHeader.Machine, hybrid != nullptr);
    for (const auto name : entries)
        print_entry(ntdll, hybrid, name, ntdll.exported(name));
    return ntdll.exported("LdrInitializeThunk") != 0;
}

int trace_map_entry() {
    const auto module = GetModuleHandleW(L"ntdll.dll");
    const auto lookup = reinterpret_cast<decltype(&NtMapViewOfSection)>(
        GetProcAddress(module, "NtMapViewOfSection"));
    if (!lookup)
        return 2;
    // An invalid section handle exercises the entry without mapping a view.
    PVOID address = nullptr;
    SIZE_T size = 0;
    std::puts("ROUTE_BEGIN import");
    std::fflush(stdout);
    const auto imported = NtMapViewOfSection(nullptr, GetCurrentProcess(), &address, 0, 0, nullptr,
                                             &size, 2, 0, PAGE_READONLY);
    std::printf("ROUTE_END import status=%08lx\n", static_cast<unsigned long>(imported));
    std::puts("ROUTE_BEGIN lookup");
    std::fflush(stdout);
    const auto resolved = lookup(nullptr, GetCurrentProcess(), &address, 0, 0, nullptr,
                                 &size, 2, 0, PAGE_READONLY);
    std::printf("ROUTE_END lookup status=%08lx\n", static_cast<unsigned long>(resolved));
    return imported < 0 && imported == resolved ? 0 : 2;
}
}

int wmain(int argc, wchar_t **argv) {
    if (argc == 1) {
        const auto module = GetModuleHandleW(L"ntdll.dll");
        Image ntdll;
        const auto process = GetCurrentProcess();
        if (!module || !ntdll.open(process, reinterpret_cast<uintptr_t>(module), true))
            return 2;
        const auto hybrid = ntdll.hybrid(process);
        std::printf("probe-main abi=%s ntdll=%p machine=%04x chpe=%d\n",
                    compiler_abi, static_cast<void *>(module), ntdll.header.FileHeader.Machine, hybrid != nullptr);
        for (const auto name : entries) {
            const auto address = reinterpret_cast<uintptr_t>(GetProcAddress(module, name));
            print_entry(ntdll, hybrid, name, address ? static_cast<DWORD>(address - ntdll.base) : 0);
        }
        return 0;
    }
    if (argc != 2)
        return 2;
    if (std::wcscmp(argv[1], L"--runtime-route") == 0)
        return trace_map_entry();
    STARTUPINFOW startup{};
    startup.cb = sizeof(startup);
    PROCESS_INFORMATION child{};
    if (!CreateProcessW(argv[1], nullptr, nullptr, nullptr, FALSE,
                        CREATE_SUSPENDED, nullptr, nullptr, &startup, &child)) {
        std::fprintf(stderr, "CreateProcessW failed: %lu\n", GetLastError());
        return 2;
    }
    const bool inspected = inspect_child(child, argv[1]);
    TerminateProcess(child.hProcess, inspected ? 0 : 2);
    WaitForSingleObject(child.hProcess, 10000);
    CloseHandle(child.hThread);
    CloseHandle(child.hProcess);
    return inspected ? 0 : 2;
}
