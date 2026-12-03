#include <windows.h>
#include <cstdio>
#include <filesystem>
#include <string>
#include <string_view>

namespace {
constexpr uintptr_t preferred_base = 0x170000000;

int fail(const char *operation) {
    std::fprintf(stderr, "LOADER_REMAP_ERROR operation=%s error=%lu\n", operation, GetLastError());
    return 2;
}
}

int wmain(int argc, wchar_t **argv) {
    if (argc != 2)
        return 2;
    const std::wstring_view mode = argv[1];
    if (mode != L"baseline" && mode != L"mapped" && mode != L"shim")
        return 2;

    // This launcher is paired with the repository's fixed-base regression fixture.
    wchar_t executable[32768];
    const DWORD length = GetModuleFileNameW(nullptr, executable, _countof(executable));
    if (!length || length >= _countof(executable))
        return fail("launcher path");
    auto target = std::filesystem::path(executable).parent_path() / L"import-name" / L"import-name-fixed.exe";
    std::wstring command = L"\"" + target.wstring() +
                           (mode == L"shim" ? L"\" --report-relocation" : L"\" 0");

    SIZE_T bytes = 0;
    InitializeProcThreadAttributeList(nullptr, 1, 0, &bytes);
    auto attributes = static_cast<LPPROC_THREAD_ATTRIBUTE_LIST>(HeapAlloc(GetProcessHeap(), 0, bytes));
    if (!attributes)
        return fail("attribute allocation");
    if (!InitializeProcThreadAttributeList(attributes, 1, 0, &bytes)) {
        const int code = fail("attribute initialization");
        HeapFree(GetProcessHeap(), 0, attributes);
        return code;
    }
    DWORD64 mitigation = PROCESS_CREATION_MITIGATION_POLICY_FORCE_RELOCATE_IMAGES_ALWAYS_ON;
    STARTUPINFOEXW startup{};
    startup.StartupInfo.cb = sizeof(startup);
    startup.lpAttributeList = attributes;
    PROCESS_INFORMATION child{};
    const BOOL created = UpdateProcThreadAttribute(attributes, 0, PROC_THREAD_ATTRIBUTE_MITIGATION_POLICY,
                                                   &mitigation, sizeof(mitigation), nullptr, nullptr) &&
                         CreateProcessW(target.c_str(), command.data(), nullptr, nullptr, TRUE,
                                        CREATE_SUSPENDED | EXTENDED_STARTUPINFO_PRESENT, nullptr, nullptr,
                                        &startup.StartupInfo, &child);
    const DWORD create_error = GetLastError();
    DeleteProcThreadAttributeList(attributes);
    HeapFree(GetProcessHeap(), 0, attributes);
    if (!created) {
        SetLastError(create_error);
        return fail("create fixture");
    }

    DWORD exit_code = 2;
    bool ready = true;
    if (mode == L"mapped") {
        const auto file = CreateFileW(target.c_str(), GENERIC_READ | GENERIC_EXECUTE,
                                      FILE_SHARE_READ | FILE_SHARE_DELETE, nullptr, OPEN_EXISTING, 0, nullptr);
        const auto mapping = file == INVALID_HANDLE_VALUE ? nullptr :
            CreateFileMappingW(file, nullptr, PAGE_READONLY | SEC_IMAGE, 0, 0, nullptr);
        const auto requested = reinterpret_cast<void *>(preferred_base);
        const auto view = mapping ? MapViewOfFile3(mapping, child.hProcess, requested, 0, 0, 0,
                                                   PAGE_READONLY, nullptr, 0) : nullptr;
        ready = view == requested;
        if (ready) {
            std::printf("LOADER_REMAP_VIEW base=%p\n", view);
            std::fflush(stdout);
        } else {
            fail("map fixture image");
        }
        if (mapping)
            CloseHandle(mapping);
        if (file != INVALID_HANDLE_VALUE)
            CloseHandle(file);
    }
    if (ready && ResumeThread(child.hThread) != DWORD(-1) &&
        WaitForSingleObject(child.hProcess, 45000) == WAIT_OBJECT_0) {
        GetExitCodeProcess(child.hProcess, &exit_code);
    } else {
        if (ready)
            fail("resume or wait for fixture");
        TerminateProcess(child.hProcess, 2);
        WaitForSingleObject(child.hProcess, INFINITE);
    }
    CloseHandle(child.hThread);
    CloseHandle(child.hProcess);
    return static_cast<int>(exit_code);
}
