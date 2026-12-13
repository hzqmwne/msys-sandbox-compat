#include <windows.h>
#include <winternl.h>
#include <cstdio>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <cwchar>

extern "C" __declspec(dllimport) int import_name_marker();

static bool check_default_event(PSECURITY_DESCRIPTOR descriptor) {
    wchar_t name[80];
    swprintf_s(name, L"cygtty.compat-test.%lu", GetCurrentProcessId());
    SECURITY_ATTRIBUTES attributes{sizeof(attributes), descriptor, FALSE};
    const auto created = CreateEventW(&attributes, TRUE, FALSE, name);
    if (!created)
        return false;
    const auto opened = OpenEventW(EVENT_MODIFY_STATE, FALSE, name);
    const bool denied = !opened && GetLastError() == ERROR_ACCESS_DENIED;
    if (opened)
        CloseHandle(opened);
    CloseHandle(created);
    return denied;
}

static bool check_runtime_event(PSECURITY_DESCRIPTOR descriptor) {
    using CreateDirectory = NTSTATUS(NTAPI *)(PHANDLE, ACCESS_MASK, POBJECT_ATTRIBUTES);
    using CreateEventObject = NTSTATUS(NTAPI *)(PHANDLE, ACCESS_MASK, POBJECT_ATTRIBUTES, ULONG,
                                                BOOLEAN);
    using OpenEventObject = NTSTATUS(NTAPI *)(PHANDLE, ACCESS_MASK, POBJECT_ATTRIBUTES);
    const auto module = GetModuleHandleW(L"ntdll.dll");
    const auto create_directory =
        reinterpret_cast<CreateDirectory>(GetProcAddress(module, "NtCreateDirectoryObject"));
    const auto create_event = reinterpret_cast<CreateEventObject>(GetProcAddress(module, "NtCreateEvent"));
    const auto open_event = reinterpret_cast<OpenEventObject>(GetProcAddress(module, "NtOpenEvent"));
    if (!create_directory || !create_event || !open_event)
        return false;

    // Initialize the shared directory through the same redirected path as the runtime.
    wchar_t path[96];
    swprintf_s(path, L"\\BaseNamedObjects\\msys-event-contract-%lu", GetCurrentProcessId());
    auto path_bytes = static_cast<USHORT>(wcslen(path) * sizeof(wchar_t));
    UNICODE_STRING directory_name{path_bytes, static_cast<USHORT>(path_bytes + sizeof(wchar_t)),
                                  path};
    OBJECT_ATTRIBUTES attributes{};
    InitializeObjectAttributes(&attributes, &directory_name, OBJ_CASE_INSENSITIVE, nullptr,
                               descriptor);
    HANDLE parent = nullptr;
    if (create_directory(&parent, STANDARD_RIGHTS_REQUIRED | 0xf, &attributes) < 0)
        return false;

    wchar_t leaf[] = L"r-event.00000001.0000000000000001";
    UNICODE_STRING event_name{sizeof(leaf) - sizeof(wchar_t), sizeof(leaf), leaf};
    InitializeObjectAttributes(&attributes, &event_name, OBJ_CASE_INSENSITIVE, parent, descriptor);
    HANDLE created = nullptr, opened = nullptr;
    constexpr ULONG notification_event = 0;
    const auto status = create_event(&created, EVENT_ALL_ACCESS, &attributes, notification_event,
                                     FALSE);
    attributes.SecurityDescriptor = nullptr;
    const bool reopened = status >= 0 && open_event(&opened, EVENT_MODIFY_STATE, &attributes) >= 0;
    if (opened)
        CloseHandle(opened);
    if (created)
        CloseHandle(created);
    CloseHandle(parent);
    return reopened;
}

static bool check_event_dacl() {
    alignas(TOKEN_USER) BYTE user[sizeof(TOKEN_USER) + SECURITY_MAX_SID_SIZE];
    DWORD returned = 0;
    if (!GetTokenInformation(GetCurrentProcessToken(), TokenUser, user, sizeof(user), &returned))
        return false;
    const auto sid = reinterpret_cast<TOKEN_USER *>(user)->User.Sid;
    alignas(ACL) BYTE storage[sizeof(ACL) + sizeof(ACCESS_ALLOWED_ACE) + SECURITY_MAX_SID_SIZE];
    const auto acl = reinterpret_cast<ACL *>(storage);
    SECURITY_DESCRIPTOR descriptor{};
    if (!InitializeAcl(acl, sizeof(storage), ACL_REVISION) ||
        !AddAccessAllowedAce(acl, ACL_REVISION, GENERIC_ALL, sid) ||
        !InitializeSecurityDescriptor(&descriptor, SECURITY_DESCRIPTOR_REVISION) ||
        !SetSecurityDescriptorDacl(&descriptor, TRUE, acl, FALSE) ||
        !SetSecurityDescriptorControl(&descriptor, SE_DACL_PROTECTED, SE_DACL_PROTECTED))
        return false;

    const bool matched = check_runtime_event(&descriptor);
    const bool default_denied = check_default_event(&descriptor);
    printf("EVENT-DACL runtime-root=%d default-denied=%d\n", matched, default_denied);
    return matched && default_denied;
}

static HANDLE open_fixed_image_section() {
    wchar_t path[MAX_PATH]{};
    if (!GetModuleFileNameW(nullptr, path, _countof(path)))
        return nullptr;
    auto filename = wcsrchr(path, L'\\');
    if (!filename || wcscpy_s(filename + 1, _countof(path) - (filename + 1 - path),
                               L"import-name-fixed.exe"))
        return nullptr;
    const auto file = CreateFileW(path, GENERIC_READ | GENERIC_EXECUTE, FILE_SHARE_READ,
                                  nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (file == INVALID_HANDLE_VALUE)
        return nullptr;
    const auto section = CreateFileMappingW(file, nullptr, PAGE_READONLY | SEC_IMAGE, 0, 0, nullptr);
    CloseHandle(file);
    return section;
}

static bool check_map_ex() {
    auto preferred = reinterpret_cast<void *>(0x170000000ULL);
    const auto section = open_fixed_image_section();
    if (!section)
        return false;

    using MapEx = NTSTATUS(NTAPI *)(HANDLE, HANDLE, void **, PLARGE_INTEGER, PSIZE_T, ULONG,
                                    ULONG, PMEM_EXTENDED_PARAMETER, ULONG);
    const auto map = reinterpret_cast<MapEx>(
        GetProcAddress(GetModuleHandleW(L"ntdll.dll"), "NtMapViewOfSectionEx"));
    const auto occupied = VirtualAlloc(preferred, 0x10000, MEM_RESERVE, PAGE_NOACCESS);
    if (!map || occupied != preferred) {
        CloseHandle(section);
        return false;
    }
    MEM_ADDRESS_REQUIREMENTS bounds{};
    MEM_EXTENDED_PARAMETER parameters[2]{};
    parameters[0].Type = MemExtendedParameterAddressRequirements;
    parameters[0].Pointer = &bounds;
    parameters[1].Type = MemExtendedParameterAttributeFlags;
    const auto attempt = [&](void **base) {
        SIZE_T size = 0;
        return map(section, GetCurrentProcess(), base, nullptr, &size, 0, PAGE_READONLY,
                   parameters, _countof(parameters));
    };
    auto explicit_base = preferred;
    const auto explicit_status = attempt(&explicit_base);
    if (explicit_status >= 0)
        UnmapViewOfFile(explicit_base);
    void *fallback = nullptr;
    const auto fallback_status = attempt(&fallback);
    if (fallback_status >= 0)
        UnmapViewOfFile(fallback);
    VirtualFree(occupied, 0, MEM_RELEASE);
    void *fixed = nullptr;
    const auto fixed_status = attempt(&fixed);
    if (fixed_status >= 0)
        UnmapViewOfFile(fixed);
    using Map = NTSTATUS(NTAPI *)(HANDLE, HANDLE, void **, ULONG_PTR, SIZE_T, PLARGE_INTEGER,
                                  PSIZE_T, ULONG, ULONG, ULONG);
    const auto legacy = reinterpret_cast<Map>(
        GetProcAddress(GetModuleHandleW(L"ntdll.dll"), "NtMapViewOfSection"));
    const auto zero_attempt = [&](ULONG_PTR zero, void **base) {
        SIZE_T size = 0;
        const auto status = legacy(section, GetCurrentProcess(), base, zero, 0, nullptr, &size,
                                   1, 0, PAGE_READONLY);
        if (status >= 0)
            UnmapViewOfFile(*base);
        return status >= 0;
    };
    void *fits = nullptr, *outside = nullptr;
    const bool zero_bits = legacy && zero_attempt(0x1ffffffffULL, &fits) && fits == preferred &&
                          zero_attempt(0xffffffffULL, &outside) &&
                          reinterpret_cast<uintptr_t>(outside) < 0x100000000ULL;
    CloseHandle(section);
    printf("MAP-EX explicit=%08lx fallback=%08lx fallback-base=%p fixed=%08lx fixed-base=%p zero-bits=%d\n",
           static_cast<ULONG>(explicit_status), static_cast<ULONG>(fallback_status), fallback,
           static_cast<ULONG>(fixed_status), fixed, zero_bits);
    return explicit_status == static_cast<NTSTATUS>(0xc0000018) && fallback_status >= 0 &&
           fallback && fallback != preferred && fixed_status >= 0 && fixed == preferred && zero_bits;
}

static bool check_loader_heap() {
    const auto ntdll = GetModuleHandleW(L"ntdll.dll");
    using AllocateEx = NTSTATUS(NTAPI *)(HANDLE, void **, PSIZE_T, ULONG, ULONG,
                                         PMEM_EXTENDED_PARAMETER, ULONG);
    using MapEx = NTSTATUS(NTAPI *)(HANDLE, HANDLE, void **, PLARGE_INTEGER, PSIZE_T, ULONG,
                                    ULONG, PMEM_EXTENDED_PARAMETER, ULONG);
    const auto allocate = reinterpret_cast<AllocateEx>(GetProcAddress(ntdll, "NtAllocateVirtualMemoryEx"));
    const auto map = reinterpret_cast<MapEx>(GetProcAddress(ntdll, "NtMapViewOfSectionEx"));
    if (!allocate || !map)
        return false;

    const auto first = reinterpret_cast<void *>(0x280000000ULL);
    const auto second = reinterpret_cast<void *>(0x290000000ULL);
    const auto third = reinterpret_cast<void *>(0x2a0000000ULL);
    const auto untouched = reinterpret_cast<void *>(0x2b0000000ULL);
    auto has_state = [](const void *address, DWORD state) {
        MEMORY_BASIC_INFORMATION info{};
        return VirtualQuery(address, &info, sizeof(info)) && info.State == state;
    };
    auto reserved = [&](const void *address) { return has_state(address, MEM_RESERVE); };
    if (!reserved(first) || !reserved(second) || !reserved(third) || !reserved(untouched))
        return false;
    constexpr uintptr_t rejected_address = 0x298000000ULL;
    const auto rejected_base = reinterpret_cast<void *>(rejected_address);
    auto rejected = rejected_base;
    SIZE_T size = 0x10000;
    if (allocate(GetCurrentProcess(), &rejected, &size, MEM_RESERVE | MEM_COMMIT, 0, nullptr, 0) !=
            static_cast<NTSTATUS>(0xc0000045) ||
        !has_state(rejected_base, MEM_FREE) ||
        !reserved(reinterpret_cast<void *>(rejected_address + 0x10000)))
        return false;
    const auto crossing = reinterpret_cast<void *>(rejected_address - 0x10000);
    if (VirtualAlloc(crossing, 0x20000, MEM_RESERVE, PAGE_NOACCESS) != crossing ||
        !VirtualFree(crossing, 0, MEM_RELEASE))
        return false;

    using Allocate = NTSTATUS(NTAPI *)(HANDLE, void **, ULONG_PTR, PSIZE_T, ULONG, ULONG);
    const auto legacy_allocate = reinterpret_cast<Allocate>(GetProcAddress(ntdll, "NtAllocateVirtualMemory"));
    constexpr uintptr_t invalid_zero_address = 0x280020000ULL;
    const auto invalid_zero_base = reinterpret_cast<void *>(invalid_zero_address);
    auto invalid_zero = invalid_zero_base;
    size = 0x10000;
    if (!legacy_allocate || !reserved(invalid_zero_base) ||
        legacy_allocate(GetCurrentProcess(), &invalid_zero, 22, &size,
                        MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE) != static_cast<NTSTATUS>(0xc000000d) ||
        !has_state(invalid_zero_base, MEM_FREE) ||
        !reserved(reinterpret_cast<void *>(invalid_zero_address + 0x10000)))
        return false;
    auto regular = first;
    size = 0x10000;
    if (legacy_allocate(GetCurrentProcess(), &regular, 1, &size, MEM_RESERVE | MEM_COMMIT,
                        PAGE_READWRITE) < 0 || regular != first)
        return false;
    *static_cast<volatile BYTE *>(regular) = 0x4e;

    constexpr uintptr_t unaligned_address = 0x280040000ULL;
    auto unaligned = reinterpret_cast<void *>(unaligned_address + 0x1001);
    size = 0x1000;
    if (legacy_allocate(GetCurrentProcess(), &unaligned, 0, &size, MEM_RESERVE, PAGE_NOACCESS) < 0 ||
        unaligned != reinterpret_cast<void *>(unaligned_address) || size != 0x3000 ||
        !reserved(reinterpret_cast<void *>(unaligned_address + 0x3000)) ||
        !VirtualFree(unaligned, 0, MEM_RELEASE))
        return false;

    const auto process = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_VM_OPERATION,
                                     FALSE, GetCurrentProcessId());
    if (!process)
        return false;
    auto fixed = second;
    size = 0x10000;
    MEM_EXTENDED_PARAMETER attributes{};
    attributes.Type = MemExtendedParameterAttributeFlags;
    const auto status = allocate(process, &fixed, &size, MEM_RESERVE | MEM_COMMIT,
                                 PAGE_READWRITE, &attributes, 1);
    if (status < 0 || fixed != second)
        return false;
    *static_cast<volatile BYTE *>(fixed) = 0x4f;
    const auto section = open_fixed_image_section();
    if (!section)
        return false;
    using Map = NTSTATUS(NTAPI *)(HANDLE, HANDLE, void **, ULONG_PTR, SIZE_T, PLARGE_INTEGER,
                                  PSIZE_T, ULONG, ULONG, ULONG);
    const auto legacy_map = reinterpret_cast<Map>(GetProcAddress(ntdll, "NtMapViewOfSection"));
    constexpr uintptr_t rejected_view_address = 0x2a0020000ULL;
    const auto rejected_view_base = reinterpret_cast<void *>(rejected_view_address);
    auto rejected_view = rejected_view_base;
    size = 0x1000;
    if (!legacy_map || !reserved(rejected_view_base) ||
        legacy_map(section, process, &rejected_view, 1, 0, nullptr, &size, 1, 0, PAGE_READONLY) !=
            static_cast<NTSTATUS>(0xc000000d) ||
        !has_state(rejected_view_base, MEM_FREE) ||
        !reserved(reinterpret_cast<void *>(rejected_view_address + 0x1000)))
        return false;

    constexpr uintptr_t rejected_ex_address = 0x2a0040000ULL;
    const auto rejected_ex_base = reinterpret_cast<void *>(rejected_ex_address);
    auto rejected_ex = rejected_ex_base;
    MEM_ADDRESS_REQUIREMENTS bounds{};
    bounds.LowestStartingAddress = rejected_ex_base;
    MEM_EXTENDED_PARAMETER requirement{};
    requirement.Type = MemExtendedParameterAddressRequirements;
    requirement.Pointer = &bounds;
    size = 0x1000;
    if (!reserved(rejected_ex_base) ||
        map(section, process, &rejected_ex, nullptr, &size, 0, PAGE_READONLY, &requirement, 1) !=
            static_cast<NTSTATUS>(0xc000000d) ||
        !has_state(rejected_ex_base, MEM_FREE) ||
        !reserved(reinterpret_cast<void *>(rejected_ex_address + 0x1000)))
        return false;

    auto mapped = third;
    size = 0;
    const auto mapped_status = map(section, process, &mapped, nullptr, &size,
                                   0, PAGE_READONLY, nullptr, 0);
    CloseHandle(process);
    CloseHandle(section);
    if (mapped_status >= 0)
        UnmapViewOfFile(mapped);
    VirtualFree(regular, 0, MEM_RELEASE);
    VirtualFree(fixed, 0, MEM_RELEASE);
    auto foreign = first;
    size = 0x10000;
    if (allocate(GetCurrentProcess(), &foreign, &size, MEM_RESERVE | MEM_RESERVE_PLACEHOLDER,
                 PAGE_NOACCESS, nullptr, 0) < 0 ||
        VirtualAlloc(first, 0x10000, MEM_RESERVE, PAGE_NOACCESS))
        return false;
    if (allocate(GetCurrentProcess(), &foreign, &size, MEM_RESERVE | MEM_REPLACE_PLACEHOLDER,
                 PAGE_READWRITE, nullptr, 0) < 0)
        return false;
    VirtualFree(foreign, 0, MEM_RELEASE);

    constexpr uintptr_t many_slices = 0x2c0000000ULL;
    for (unsigned index = 0; index < 160; ++index) {
        auto address = reinterpret_cast<void *>(many_slices + index * 0x20000);
        auto neighbor = reinterpret_cast<void *>(many_slices + index * 0x20000 + 0x10000);
        if (VirtualAlloc(address, 0x10000, MEM_RESERVE, PAGE_NOACCESS) != address ||
            !VirtualFree(address, 0, MEM_RELEASE) || !reserved(neighbor))
            return false;
    }

    const bool intact = reserved(untouched);
    printf("LOADER-HEAP regular=1 ex=1 image=%d untouched=%d rejected=1 foreign=1 slices=160\n",
           mapped_status >= 0 && mapped == third, intact);
    return mapped_status >= 0 && mapped == third && intact;
}

int main(int argc, char **argv) {
    if (argc == 2 && !std::strcmp(argv[1], "--loader-heap"))
        return check_loader_heap() ? 0 : 1;
    if (argc == 2 && !std::strcmp(argv[1], "--map-ex"))
        return check_map_ex() ? 0 : 1;
    if (argc == 3 && !std::strcmp(argv[1], "--loader-threads")) {
        const auto parameters = reinterpret_cast<const BYTE *>(
            NtCurrentTeb()->ProcessEnvironmentBlock->ProcessParameters);
        ULONG threads = 0;
        memcpy(&threads, parameters + 0x40c, sizeof(threads));
        printf("LoaderThreads=%lu\n", threads);
        return import_name_marker() == 7 && threads == strtoul(argv[2], nullptr, 10) ? 0 : 1;
    }
    const char *entries[] = {
        "NtCreateDirectoryObject", "NtCreateSection", "NtCreateMutant",
        "NtCreateSymbolicLinkObject", "NtCreateNamedPipeFile", "NtMapViewOfSection",
        "NtCreateUserProcess", "NtSetInformationToken", "NtSetSecurityObject",
        "NtCreateEvent", "NtOpenFile", "NtCreateFile", "NtMapViewOfSectionEx",
    };
    const auto ntdll = GetModuleHandleW(L"ntdll.dll");
    unsigned installed = 0;
    for (unsigned index = 0; index < _countof(entries); ++index) {
        auto code = reinterpret_cast<const BYTE *>(GetProcAddress(ntdll, entries[index]));
        if (code && code[0] == 0xe9)
            installed |= 1u << index;
    }
    const auto expected = argc >= 2 ? strtoul(argv[1], nullptr, 16) : 0x1fff;
    const int marker = import_name_marker();
    printf("IMPORT-NAME-MATCH marker=%d hooks=%03x base=%p\n", marker, installed,
           static_cast<void *>(GetModuleHandleW(nullptr)));
    const bool check_events = argc == 3 && std::strcmp(argv[2], "--event-dacl") == 0;
    return marker == 7 && installed == expected && (!check_events || check_event_dacl()) ? 0 : 1;
}
