#include <windows.h>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <intrin.h>

extern "C" __declspec(dllimport) int import_name_marker();

static bool check_event(SECURITY_ATTRIBUTES &attributes, const wchar_t *prefix, bool expect_open) {
    wchar_t name[80];
    swprintf_s(name, L"%ls%lu", prefix, GetCurrentProcessId());
    const auto created = CreateEventW(&attributes, TRUE, FALSE, name);
    if (!created)
        return false;
    const auto opened = OpenEventW(EVENT_MODIFY_STATE, FALSE, name);
    const DWORD error = opened ? ERROR_SUCCESS : GetLastError();
    if (opened)
        CloseHandle(opened);
    CloseHandle(created);
    const DWORD expected = expect_open ? ERROR_SUCCESS : ERROR_ACCESS_DENIED;
    return error == expected;
}

static bool check_pty_event_dacl() {
    alignas(TOKEN_USER) BYTE user[sizeof(TOKEN_USER) + SECURITY_MAX_SID_SIZE];
    DWORD returned = 0;
    if (!GetTokenInformation(GetCurrentProcessToken(), TokenUser, user, sizeof(user), &returned))
        return false;
    const auto sid = reinterpret_cast<TOKEN_USER *>(user)->User.Sid;
    alignas(ACL) BYTE storage[sizeof(ACL) + sizeof(ACCESS_ALLOWED_ACE) + SECURITY_MAX_SID_SIZE];
    const auto acl = reinterpret_cast<ACL *>(storage);
    SECURITY_DESCRIPTOR descriptor{};
    if (!InitializeAcl(acl, sizeof(storage), ACL_REVISION) ||
        !AddAccessAllowedAce(acl, ACL_REVISION, EVENT_ALL_ACCESS, sid) ||
        !InitializeSecurityDescriptor(&descriptor, SECURITY_DESCRIPTOR_REVISION) ||
        !SetSecurityDescriptorDacl(&descriptor, TRUE, acl, FALSE) ||
        !SetSecurityDescriptorControl(&descriptor, SE_DACL_PROTECTED, SE_DACL_PROTECTED))
        return false;

    SECURITY_ATTRIBUTES attributes{sizeof(attributes), &descriptor, FALSE};
    const bool matched = check_event(attributes, L"cygtty.compat-test.", true);
    const bool unrelated = check_event(attributes, L"compat-test.", false);
    printf("PTY-EVENT-DACL matched=%d unrelated=%d\n", matched, unrelated);
    return matched && unrelated;
}

__declspec(noinline) static void *execution_image_base() {
    MEMORY_BASIC_INFORMATION info{};
    return VirtualQuery(_ReturnAddress(), &info, sizeof(info)) ? info.AllocationBase : nullptr;
}

int main(int argc, char **argv) {
    const char *entries[] = {
        "NtCreateDirectoryObject", "NtCreateSection", "NtCreateMutant",
        "NtCreateSymbolicLinkObject", "NtCreateNamedPipeFile", "NtMapViewOfSection",
        "NtCreateUserProcess", "NtSetInformationToken", "NtSetSecurityObject",
        "NtCreateEvent",
    };
    const auto ntdll = GetModuleHandleW(L"ntdll.dll");
    unsigned installed = 0;
    for (unsigned index = 0; index < _countof(entries); ++index) {
        auto code = reinterpret_cast<const BYTE *>(GetProcAddress(ntdll, entries[index]));
        if (code && code[0] == 0xe9)
            installed |= 1u << index;
    }
    const auto expected = argc >= 2 ? strtoul(argv[1], nullptr, 16) : 0x3ff;
    const int marker = import_name_marker();
    printf("IMPORT-NAME-MATCH marker=%d hooks=%03x base=%p pc-base=%p\n", marker, installed,
           static_cast<void *>(GetModuleHandleW(nullptr)), execution_image_base());
    if (argc == 2 && std::strcmp(argv[1], "--report-relocation") == 0)
        return marker == 7 ? 0 : 1;
    const bool check_events = argc == 3 && std::strcmp(argv[2], "--event-dacl") == 0;
    return marker == 7 && installed == expected && (!check_events || check_pty_event_dacl()) ? 0 : 1;
}
