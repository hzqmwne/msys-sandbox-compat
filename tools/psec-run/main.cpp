#include "policy.h"
#include "msys_sandbox_compat/command_line.h"
#include "msys_sandbox_compat/diagnostics.h"
#include <windows.h>
#include <filesystem>
#include <cstdio>
#include <stdexcept>
#include <string>
#include <utility>
#include <vector>

namespace fs = std::filesystem;
using msys_sandbox_compat::LogLevel;

static msys_sandbox_compat::DiagnosticLog diagnostics;
static bool trace_requested = false;

static void write_diagnostic(const char *format, ...) {
    va_list args;
    va_start(args, format);
    diagnostics.write(stderr, format, args);
    va_end(args);
}

static std::runtime_error win32_error(const char *what, DWORD error) {
    return std::runtime_error(std::string(what) + ": Win32 " + std::to_string(error));
}

static void check(bool ok, const char *what) {
    if (!ok)
        throw win32_error(what, GetLastError());
}
static void hrcheck(HRESULT hr, const char *what) {
    if (FAILED(hr)) {
        char detail[32];
        snprintf(detail, sizeof(detail), ": HRESULT %08lx", static_cast<DWORD>(hr));
        throw std::runtime_error(std::string(what) + detail);
    }
}

using CloseEnvironment = void(WINAPI *)(HANDLE);
using CheckVersion = HRESULT(WINAPI *)(DWORD, BOOLEAN *, DWORD *);
static constexpr char usage[] =
    "Run a command in a native Windows process security environment.\n\n"
    "Usage: psec-run --policy=FILE [OPTIONS] -- COMMAND [ARGUMENTS...]\n"
    "       psec-run -h | --help | -V | --version\n\n"
    "  --psec-version=auto|1.0|1.1    Select the native policy contract (default: auto).\n"
    "  --psec-trace=FILE              Save a native PSEC Learning Mode ETL after the command exits.\n"
    "  --log-level=off|error|warning|info|trace  Set diagnostic level (default: off).\n"
    "  --log-file=FILE                Append UTF-8 diagnostics to FILE instead of stderr.\n";
static BOOL WINAPI wait_control(DWORD event) { return event == CTRL_C_EVENT; }

struct LearningModeTrace {
    using Start = HRESULT(WINAPI *)(HANDLE, HANDLE *);
    using StartWithOptions = HRESULT(WINAPI *)(HANDLE, int, HANDLE *);
    using SupportsSource = BOOL(WINAPI *)(int);
    using Stop = HRESULT(WINAPI *)(HANDLE, LPCWSTR);
    using Close = void(WINAPI *)(HANDLE);
    static constexpr int access = 1, network = 2;

    void start(HMODULE dll, HANDLE environment) {
        const auto legacy = reinterpret_cast<Start>(GetProcAddress(dll, "StartLearningModeTrace"));
        const auto with_options = reinterpret_cast<StartWithOptions>(
            GetProcAddress(dll, "StartLearningModeTraceWithOptions"));
        const auto supports_source = reinterpret_cast<SupportsSource>(
            GetProcAddress(dll, "IsLearningModeTraceSourceOptionSupported"));
        stop = reinterpret_cast<Stop>(GetProcAddress(dll, "StopLearningModeTrace"));
        close = reinterpret_cast<Close>(GetProcAddress(dll, "CloseLearningModeTrace"));
        const bool include_network = with_options && supports_source && supports_source(network);
        if (!stop || !close || (!include_network && !legacy))
            throw std::runtime_error("native PSEC Learning Mode trace exports unavailable");

        HANDLE started = nullptr;
        if (include_network)
            hrcheck(with_options(environment, access | network, &started),
                    "StartLearningModeTraceWithOptions");
        else
            hrcheck(legacy(environment, &started), "StartLearningModeTrace");
        if (!started || started == INVALID_HANDLE_VALUE)
            throw std::runtime_error("native PSEC Learning Mode returned an invalid trace handle");
        handle = started;
        if (diagnostics.enabled(LogLevel::info))
            write_diagnostic("[PSEC] trace sources=%s\n", include_network ? "access,network" : "access");
    }

    void save(const fs::path &path) {
        // Stage beside the destination so publication is a same-volume rename without replacement.
        auto directory = path.parent_path() /
                         (L".psec-trace-" + std::to_wstring(GetCurrentProcessId()) + L"-" +
                          std::to_wstring(GetTickCount64()));
        staged_file = directory / L"capture.etl";
        check(CreateDirectoryW(directory.c_str(), nullptr), "create ETL staging directory");
        staging_directory = std::move(directory);
        hrcheck(stop(handle, staged_file.c_str()), "StopLearningModeTrace");
        check(MoveFileW(staged_file.c_str(), path.c_str()), "publish PSEC ETL");
    }

    void reset() {
        if (handle)
            close(handle);
        if (!staging_directory.empty()) {
            DeleteFileW(staged_file.c_str());
            RemoveDirectoryW(staging_directory.c_str());
        }
    }

private:
    HANDLE handle{};
    Stop stop{};
    Close close{};
    fs::path staging_directory, staged_file;
};

struct Resources {
    HMODULE dll{};
    HANDLE environment{};
    CloseEnvironment close{};
    PROCESS_INFORMATION child{};
    LPPROC_THREAD_ATTRIBUTE_LIST attributes{};
    HANDLE job{};
    LearningModeTrace trace;
    std::vector<HANDLE> stdio;
    ~Resources() {
        if (job)
            CloseHandle(job);
        trace.reset();
        if (child.hThread)
            CloseHandle(child.hThread);
        if (child.hProcess)
            CloseHandle(child.hProcess);
        if (attributes)
            DeleteProcThreadAttributeList(attributes);
        for (auto h : stdio)
            CloseHandle(h);
        if (environment)
            close(environment);
        if (dll)
            FreeLibrary(dll);
    }
};
int wmain(int argc, wchar_t **argv) try {
    const std::wstring_view request = argc == 2 ? argv[1] : L"";
    if (request == L"-h" || request == L"--help") {
        fputs(usage, stdout);
        return 0;
    }
    if (request == L"-V" || request == L"--version") {
        puts(MSYS_SANDBOX_COMPAT_VERSION);
        return 0;
    }
    fs::path policy_file, log_file, trace_file;
    auto log_level = LogLevel::off;
    int first = 1;
    int requested_minor = -1;
    for (; first < argc; ++first) {
        const std::wstring_view arg = argv[first];
        if (arg == L"--") {
            ++first;
            break;
        }
        const auto equals = arg.find(L'=');
        const auto key = arg.substr(0, equals);
        const auto value =
            equals == std::wstring_view::npos ? std::wstring_view{} : arg.substr(equals + 1);
        if (key == L"--policy" && !value.empty())
            policy_file = value;
        else if (key == L"--log-file" && !value.empty())
            log_file = value;
        else if (key == L"--psec-trace" && !value.empty())
            trace_file = value;
        else if (key == L"--log-level") {
            const auto level = msys_sandbox_compat::find_log_level(value);
            if (!level) {
                fputs("psec-run: invalid --log-level value\n", stderr);
                fputs(usage, stderr);
                return 2;
            }
            log_level = *level;
        } else if (arg == L"--psec-version=auto")
            requested_minor = -1;
        else if (arg == L"--psec-version=1.0")
            requested_minor = 0;
        else if (arg == L"--psec-version=1.1")
            requested_minor = 1;
        else {
            fputs(usage, stderr);
            return 2;
        }
    }
    if (policy_file.empty() || first >= argc || !*argv[first]) {
        fputs(usage, stderr);
        return 2;
    }
    trace_requested = !trace_file.empty();
    if (trace_requested) {
        trace_file = fs::absolute(trace_file);
        if (log_level != LogLevel::off && !log_file.empty()) {
            const auto trace_path = fs::weakly_canonical(trace_file);
            const auto log_path = fs::weakly_canonical(fs::absolute(log_file));
            std::error_code error;
            if (CompareStringOrdinal(trace_path.c_str(), -1, log_path.c_str(), -1, TRUE) ==
                    CSTR_EQUAL ||
                fs::equivalent(trace_path, log_path, error))
                throw std::runtime_error("PSEC trace and launcher log must use different files");
        }
    }
    check(diagnostics.configure(log_level, log_file), "open log file");
    if (trace_requested) {
        if (fs::exists(trace_file))
            throw std::runtime_error("PSEC trace output already exists: " + trace_file.u8string());
        if (!fs::is_directory(trace_file.parent_path()))
            throw std::runtime_error("PSEC trace output directory does not exist: " +
                                     trace_file.parent_path().u8string());
    }
    const psec_run::Policy policy(policy_file);
    const unsigned needed = policy.needs_minor_one() ? 1 : 0;
    const auto minor = requested_minor < 0 ? needed : static_cast<unsigned>(requested_minor);
    if (minor < needed)
        throw std::runtime_error("the requested policy needs PSEC 1.1");
    flatbuffers::FlatBufferBuilder buffer;
    policy.serialize(buffer, static_cast<uint16_t>(minor), trace_requested);
    std::vector<BYTE> attrs; // Must outlive Resources::attributes.
    Resources r;
    r.dll = LoadLibraryExW(L"processmodel.dll", nullptr, LOAD_LIBRARY_SEARCH_SYSTEM32);
    check(r.dll != nullptr, "load processmodel.dll");
    auto create = (HRESULT(WINAPI *)(LPCVOID, DWORD, DWORD, HANDLE *))GetProcAddress(
        r.dll, "CreateProcessSecurityEnvironment");
    auto support = (HRESULT(WINAPI *)(UINT64 *))GetProcAddress(
        r.dll, "QueryProcessSecurityEnvironmentSupport");
    r.close = (CloseEnvironment)GetProcAddress(r.dll, "CloseProcessSecurityEnvironment");
    if (!create || !support || !r.close)
        throw std::runtime_error("native PSEC exports required");
    const auto version_support = reinterpret_cast<CheckVersion>(
        GetProcAddress(r.dll, "IsProcessSecurityEnvironmentVersionSupported"));
    DWORD supported_minor = 0;
    BOOLEAN supported = TRUE;
    if (version_support)
        hrcheck(version_support(1, &supported, &supported_minor), "query PSEC version");
    if (!supported || supported_minor < minor)
        throw std::runtime_error("requested PSEC contract is unavailable");
    UINT64 flags = 0;
    hrcheck(support(&flags), "query PSEC support");
    if (!policy.deny.empty() && !(flags & psec_run::support_deny))
        throw std::runtime_error("PSEC fs_deny unavailable");
    if (!policy.enumerate.empty() && !(flags & psec_run::support_enumerate))
        throw std::runtime_error("PSEC fs_enumerate unavailable");
    if (policy.needs_ingress() && !(flags & psec_run::support_ingress))
        throw std::runtime_error("PSEC network ingress unavailable");
    hrcheck(create(buffer.GetBufferPointer(), (DWORD)buffer.GetSize(), 0, &r.environment),
            "CreateProcessSecurityEnvironment");
    if (diagnostics.enabled(LogLevel::info))
        write_diagnostic("[PSEC] native contract=1.%u support=%llx\n", minor, flags);
    if (trace_requested)
        r.trace.start(r.dll, r.environment);
    STARTUPINFOEXW startup{};
    startup.StartupInfo.cb = sizeof(startup);
    startup.StartupInfo.dwFlags = STARTF_USESTDHANDLES;
    const DWORD ids[] = {STD_INPUT_HANDLE, STD_OUTPUT_HANDLE, STD_ERROR_HANDLE};
    HANDLE *outputs[] = {&startup.StartupInfo.hStdInput, &startup.StartupInfo.hStdOutput,
                         &startup.StartupInfo.hStdError};
    for (int i = 0; i < 3; ++i) {
        HANDLE h = nullptr, source = GetStdHandle(ids[i]);
        if (source && source != INVALID_HANDLE_VALUE)
            check(DuplicateHandle(GetCurrentProcess(), source, GetCurrentProcess(), &h, 0, TRUE,
                                  DUPLICATE_SAME_ACCESS),
                  "duplicate stdio");
        else {
            SECURITY_ATTRIBUTES sa{sizeof(sa), nullptr, TRUE};
            h = CreateFileW(L"NUL", i ? GENERIC_WRITE : GENERIC_READ,
                            FILE_SHARE_READ | FILE_SHARE_WRITE, &sa, OPEN_EXISTING, 0, nullptr);
            check(h != INVALID_HANDLE_VALUE, "NUL stdio");
        }
        r.stdio.push_back(h);
        *outputs[i] = h;
    }
    SIZE_T size = 0;
    InitializeProcThreadAttributeList(nullptr, 2, 0, &size);
    attrs.resize(size);
    const auto attributes = reinterpret_cast<LPPROC_THREAD_ATTRIBUTE_LIST>(attrs.data());
    check(InitializeProcThreadAttributeList(attributes, 2, 0, &size), "init attributes");
    r.attributes = attributes;
    startup.lpAttributeList = r.attributes;
    check(UpdateProcThreadAttribute(r.attributes, 0, 35 | 0x00020000, &r.environment,
                                    sizeof(HANDLE), nullptr, nullptr),
          "PSEC process attribute");
    check(UpdateProcThreadAttribute(r.attributes, 0, PROC_THREAD_ATTRIBUTE_HANDLE_LIST,
                                    r.stdio.data(), r.stdio.size() * sizeof(HANDLE), nullptr,
                                    nullptr),
          "stdio handle list");
    const std::filesystem::path target(argv[first]);
    const auto executable = target.has_parent_path()
                                ? std::filesystem::absolute(target)
                                : std::filesystem::path{};
    auto command = std::wstring(msys_sandbox_compat::command_tail(GetCommandLineW(), first));
    r.job = CreateJobObjectW(nullptr, nullptr);
    check(r.job != nullptr, "CreateJobObject");
    JOBOBJECT_EXTENDED_LIMIT_INFORMATION limits{};
    limits.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
    check(
        SetInformationJobObject(r.job, JobObjectExtendedLimitInformation, &limits, sizeof(limits)),
        "kill-on-close job");
    check(CreateProcessW(executable.empty() ? nullptr : executable.c_str(), command.data(), nullptr, nullptr, TRUE,
                         EXTENDED_STARTUPINFO_PRESENT | CREATE_SUSPENDED, nullptr, nullptr,
                         &startup.StartupInfo, &r.child),
          "CreateProcess PSEC");
    if (!AssignProcessToJobObject(r.job, r.child.hProcess)) {
        const auto error = GetLastError();
        TerminateProcess(r.child.hProcess, 1);
        throw win32_error("AssignProcessToJobObject", error);
    }
    check(SetConsoleCtrlHandler(wait_control, TRUE), "register PSEC waiting-host Ctrl+C handler");
    check(ResumeThread(r.child.hThread) != (DWORD)-1, "ResumeThread");
    check(WaitForSingleObject(r.child.hProcess, INFINITE) == WAIT_OBJECT_0, "wait workload");
    DWORD exit = 1;
    check(GetExitCodeProcess(r.child.hProcess, &exit), "workload exit code");
    if (trace_requested) {
        try {
            check(CloseHandle(std::exchange(r.job, nullptr)), "close PSEC job");
            r.trace.save(trace_file);
        } catch (const std::exception &ex) {
            throw std::runtime_error(std::string(ex.what()) + " (workload exit=" +
                                     std::to_string(exit) + ")");
        }
    }
    if (diagnostics.enabled(LogLevel::info))
        write_diagnostic("[PSEC] exit=%lu\n", exit);
    return (int)exit;
} catch (const std::exception &ex) {
    if (trace_requested || diagnostics.enabled(LogLevel::error))
        write_diagnostic("[PSEC error] %s\n", ex.what());
    return 1;
}
