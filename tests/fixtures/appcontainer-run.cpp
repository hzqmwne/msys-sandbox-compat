#include "msys_sandbox_compat/command_line.h"
#include <windows.h>
#include <sddl.h>
#include <userenv.h>
#include <cstdio>
#include <string>
#include <string_view>
#include <vector>

static int failure(const char *operation, unsigned long code) {
    fprintf(stderr, "[appcontainer] %s failed: 0x%08lx\n", operation, code);
    return 1;
}

int wmain(int argc, wchar_t **argv) {
    if (argc < 3 || std::wstring_view(argv[2]).find(L"msys-compat-ci.") != 0)
        return 2;
    const std::wstring_view operation = argv[1];
    const auto name = argv[2];
    if (operation == L"delete" && argc == 3) {
        const auto status = DeleteAppContainerProfile(name);
        return FAILED(status) ? failure("delete profile", status) : 0;
    }
    if (operation == L"create" && argc == 3) {
        PSID sid = nullptr;
        const auto status = CreateAppContainerProfile(name, name, name, nullptr, 0, &sid);
        if (FAILED(status))
            return failure("create profile", status);
        LPWSTR text = nullptr;
        const BOOL converted = ConvertSidToStringSidW(sid, &text);
        const auto error = GetLastError();
        FreeSid(sid);
        if (!converted) {
            DeleteAppContainerProfile(name);
            return failure("format package SID", error);
        }
        printf("%ls\n", text);
        LocalFree(text);
        return 0;
    }
    if (operation != L"run" || argc < 4)
        return 2;

    PSID sid = nullptr;
    const auto status = DeriveAppContainerSidFromAppContainerName(name, &sid);
    if (FAILED(status))
        return failure("derive package SID", status);
    SIZE_T size = 0;
    InitializeProcThreadAttributeList(nullptr, 1, 0, &size);
    std::vector<BYTE> storage(size);
    auto attributes = reinterpret_cast<LPPROC_THREAD_ATTRIBUTE_LIST>(storage.data());
    SECURITY_CAPABILITIES caps{sid, nullptr, 0, 0};
    if (!InitializeProcThreadAttributeList(attributes, 1, 0, &size)) {
        const auto error = GetLastError();
        FreeSid(sid);
        return failure("initialize attributes", error);
    }
    const BOOL updated = UpdateProcThreadAttribute(attributes, 0,
        PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES, &caps, sizeof(caps), nullptr, nullptr);
    PROCESS_INFORMATION process{};
    DWORD error = GetLastError();
    BOOL created = FALSE;
    if (updated) {
        STARTUPINFOEXW startup{};
        startup.StartupInfo.cb = sizeof(startup);
        startup.StartupInfo.dwFlags = STARTF_USESTDHANDLES;
        startup.StartupInfo.hStdInput = GetStdHandle(STD_INPUT_HANDLE);
        startup.StartupInfo.hStdOutput = GetStdHandle(STD_OUTPUT_HANDLE);
        startup.StartupInfo.hStdError = GetStdHandle(STD_ERROR_HANDLE);
        startup.lpAttributeList = attributes;
        std::wstring command(msys_sandbox_compat::command_tail(GetCommandLineW(), 3));
        created = CreateProcessW(argv[3], command.data(), nullptr, nullptr, TRUE,
            EXTENDED_STARTUPINFO_PRESENT | CREATE_NO_WINDOW, nullptr, nullptr,
            &startup.StartupInfo, &process);
        error = GetLastError();
    }
    DeleteProcThreadAttributeList(attributes);
    FreeSid(sid);
    if (!created)
        return failure(updated ? "create child" : "set security capabilities", error);
    CloseHandle(process.hThread);
    const auto waited = WaitForSingleObject(process.hProcess, 25000);
    DWORD exit_code = 0;
    if (waited != WAIT_OBJECT_0 || !GetExitCodeProcess(process.hProcess, &exit_code)) {
        error = waited == WAIT_TIMEOUT ? ERROR_TIMEOUT : GetLastError();
        TerminateProcess(process.hProcess, 1);
        CloseHandle(process.hProcess);
        return failure("wait for child", error);
    }
    CloseHandle(process.hProcess);
    return static_cast<int>(exit_code);
}
