#include "host.h"
#include "console_stdio.h"
#include "msys_sandbox_compat/agent.h"
#include <array>
#include <climits>
#include <optional>
#include <cstdio>
#include <stdexcept>
#include "pseudoconsole.h"

using namespace msys_sandbox_compat;
namespace fs = std::filesystem;

// The launcher owns preparation of its explicit target even inside a relay tree.
extern "C" __declspec(dllexport) void msys_sandbox_compat_owns_children() {}

namespace {
struct UsageError : std::runtime_error {
    using std::runtime_error::runtime_error;
};

#ifdef MSYS_SANDBOX_COMPAT_EMBEDDED
constexpr bool allow_legacy_cli = false;
#else
constexpr bool allow_legacy_cli = true;
#endif

constexpr char usage[] =
    "Launch Windows commands with MSYS sandbox compatibility.\n\n"
    "Usage: msys-sandbox-compat-shim [OPTIONS] -- COMMAND [ARGUMENTS...]\n"
    "       msys-sandbox-compat-shim -h | --help | -V | --version\n";

constexpr char options_help[] =
    "\n"
    "  --terminal=auto|inherit|conpty  Select terminal behavior (default: auto).\n"
    "      auto                       Bridge only console streams when available.\n"
    "      inherit                    Pass standard handles directly to COMMAND.\n"
    "      conpty                     Start an inner ConPTY with VT input on stdin.\n"
    "  --conpty-size=COLSxROWS         Use a fixed inner ConPTY size.\n"
    "  --propagation=on|off           Prepare descendant processes (default: on).\n"
    "  --native-relay=on|off          Relay through native processes (default: on).\n"
    "  --modules=NAME:MODE[,NAME:MODE...]  Set module modes (auto, on, off).\n"
    "  --log-level=off|error|warning|info|trace  Set diagnostic level (default: off).\n"
    "  --log-file=FILE               Append UTF-8 diagnostics to FILE instead of stderr.\n";

bool parse_terminal_size(std::wstring_view value, COORD &size) {
    const auto read_dimension = [&](SHORT &dimension) {
        unsigned number = 0;
        while (!value.empty() && value.front() >= L'0' && value.front() <= L'9') {
            number = number * 10 + static_cast<unsigned>(value.front() - L'0');
            if (number > SHRT_MAX)
                return false;
            value.remove_prefix(1);
        }
        dimension = static_cast<SHORT>(number);
        return number != 0;
    };
    if (!read_dimension(size.X) || value.empty() || value.front() != L'x')
        return false;
    value.remove_prefix(1);
    return read_dimension(size.Y) && value.empty();
}

LogLevel parse_log_level(std::wstring_view value) {
    if (const auto level = find_log_level(value))
        return *level;
    throw UsageError("invalid --log-level value");
}

enum class ModuleMode { automatic, on, off };

constexpr struct {
    const wchar_t *name;
    Module module;
    ModuleMode default_mode;
    const char *description;
} module_options[] = {
    {L"heap-window", Module::heap_window, ModuleMode::automatic,
     "Reserve the MSYS address window during creation."},
    {L"loader-heap", Module::loader_heap, ModuleMode::automatic,
     "Hold the address window during loading (auto: MSYS/Cygwin on Arm hosts)."},
    {L"exe-placement", Module::exe_placement, ModuleMode::automatic,
     "Keep MSYS executable mappings compatible with fork."},
    {L"dll-placement", Module::dll_placement, ModuleMode::automatic,
     "Prefer compatible MSYS DLL image addresses."},
    {L"named-objects", Module::named_objects, ModuleMode::automatic,
     "Adapt the MSYS named-object namespace and access."},
    {L"process-dacl", Module::process_dacl, ModuleMode::automatic,
     "Adapt process and thread object access."},
    {L"token-dacl", Module::token_dacl, ModuleMode::automatic,
     "Adapt the default object DACL."},
    {L"serial-loader", Module::serial_loader, ModuleMode::automatic,
     "Request serial loading (auto: ARM64EC creation paths on Arm hosts)."},
};

using ModuleOverrides = std::array<std::optional<ModuleMode>, std::size(module_options)>;

ModuleMode parse_module_mode(std::wstring_view mode) {
    if (mode == L"auto")
        return ModuleMode::automatic;
    if (mode == L"on")
        return ModuleMode::on;
    if (mode == L"off")
        return ModuleMode::off;
    throw UsageError("--modules mode must be auto, on or off");
}

void parse_modules(std::wstring_view list, ModuleOverrides &overrides) {
    for (;;) {
        const auto comma = list.find(L',');
        const auto entry = list.substr(0, comma);
        const auto colon = entry.find(L':');
        if (colon == 0 || colon == std::wstring_view::npos)
            throw UsageError("--modules expects NAME:MODE");
        const auto name = entry.substr(0, colon);
        size_t i = 0;
        while (i < overrides.size() && name != module_options[i].name)
            ++i;
        if (i == overrides.size())
            throw UsageError("unknown compatibility module: " + fs::path(name).u8string());
        const auto mode = parse_module_mode(entry.substr(colon + 1));
        if (overrides[i] && *overrides[i] != mode)
            throw UsageError("conflicting modes for module: " + fs::path(name).u8string());
        overrides[i] = mode;
        if (comma == std::wstring_view::npos)
            return;
        list.remove_prefix(comma + 1);
    }
}
} // namespace

static BOOL WINAPI wait_control(DWORD event) { return event == CTRL_C_EVENT; }

int wmain(int argc, wchar_t **argv) try {
    const std::wstring_view request = argc == 2 ? argv[1] : L"";
    if (request == L"-h" || request == L"--help") {
        fputs(usage, stdout);
        fputs(options_help, stdout);
        fputs("\nModules:\n", stdout);
        for (const auto &option : module_options)
            fprintf(stdout, "  %-15ls %s\n", option.name, option.description);
        return 0;
    }
    if (request == L"-V" || request == L"--version") {
        puts(MSYS_SANDBOX_COMPAT_VERSION);
        return 0;
    }
    if (allow_legacy_cli)
        configure_host_log(LogLevel::info, {});
    auto log_level = LogLevel::off;
    fs::path log_path;
    bool force_conpty = false;
    bool disable_conpty = false;
    bool fixed_terminal_size = false;
    bool propagate = true;
    bool enable_native_relay = false;
    bool disable_native_relay = false;
    ModuleOverrides module_overrides{};
    std::wstring input_script;
    COORD terminal_size{100, 30};
    StandardHandles stdio{GetStdHandle(STD_INPUT_HANDLE), GetStdHandle(STD_OUTPUT_HANDLE),
                          GetStdHandle(STD_ERROR_HANDLE)};
    const HANDLE initial_error = stdio[2];
    SessionStdio session_stdio;
    const bool session_owner = argc > 1 && std::wstring_view(argv[1]) == session_stdio_option;
    bool explicit_options = session_owner || !allow_legacy_cli;
    bool separated = false;
    int first = 1;
    if (session_owner) {
        if (argc < 7)
            throw UsageError("invalid console session arguments");
        disable_conpty = true;
        session_stdio.receive(argv + 2, stdio);
        first = 5;
    }
    while (first < argc) {
        const std::wstring_view option = argv[first];
        const auto equals = option.find(L'=');
        const auto key = option.substr(0, equals);
        const auto value = equals == std::wstring_view::npos ? std::wstring_view{}
                                                             : option.substr(equals + 1);
        if (option == L"--") {
            separated = true;
            ++first;
            break;
        } else if (key == L"--terminal" && equals != std::wstring_view::npos) {
            if (session_owner || (value != L"auto" && value != L"inherit" && value != L"conpty"))
                throw UsageError("invalid --terminal value");
            explicit_options = true;
            disable_conpty = value == L"inherit";
            force_conpty = value == L"conpty";
            ++first;
        } else if (key == L"--propagation" && equals != std::wstring_view::npos) {
            if (value != L"on" && value != L"off")
                throw UsageError("--propagation expects on or off");
            explicit_options = true;
            propagate = value == L"on";
            ++first;
        } else if (key == L"--native-relay" && equals != std::wstring_view::npos) {
            if (value != L"on" && value != L"off")
                throw UsageError("--native-relay expects on or off");
            explicit_options = true;
            enable_native_relay |= value == L"on";
            disable_native_relay |= value == L"off";
            ++first;
        } else if (key == L"--modules" && equals != std::wstring_view::npos) {
            explicit_options = true;
            parse_modules(value, module_overrides);
            ++first;
        } else if (key == L"--conpty-size" && equals != std::wstring_view::npos) {
            if (session_owner || !parse_terminal_size(value, terminal_size))
                throw UsageError("--conpty-size expects COLSxROWS");
            explicit_options = true;
            fixed_terminal_size = true;
            ++first;
        } else if (key == L"--log-level" && equals != std::wstring_view::npos) {
            explicit_options = true;
            log_level = parse_log_level(value);
            ++first;
        } else if (key == L"--log-file" && equals != std::wstring_view::npos) {
            if (value.empty())
                throw UsageError("--log-file requires a path");
            explicit_options = true;
            log_path = value;
            ++first;
        } else if (allow_legacy_cli && option == L"--trace") {
            log_level = LogLevel::trace;
            ++first;
        } else if (allow_legacy_cli && option == L"--native-relay") {
            enable_native_relay = true;
            ++first;
        } else if (allow_legacy_cli && option == L"--no-native-relay") {
            disable_native_relay = true;
            ++first;
        } else if (allow_legacy_cli && option == L"--conpty") {
            force_conpty = true;
            ++first;
        } else if (allow_legacy_cli && option == L"--no-conpty") {
            disable_conpty = true;
            ++first;
        } else if (allow_legacy_cli && option == L"--conpty-script" && first + 1 < argc) {
            force_conpty = true;
            input_script = argv[first + 1];
            first += 2;
        } else if (allow_legacy_cli && option == L"--conpty-size" && first + 1 < argc) {
            check(parse_terminal_size(argv[first + 1], terminal_size), "terminal size WIDTHxHEIGHT");
            fixed_terminal_size = true;
            first += 2;
        } else if (allow_legacy_cli && option == L"--runtime" && first + 1 < argc) {
            // Retain the old spelling for existing launch commands.
            first += 2;
        } else {
            if (option.substr(0, 2) == L"--")
                throw UsageError("unknown option: " + fs::path(option).u8string());
            break;
        }
    }
    if (explicit_options && !separated)
        throw UsageError("expected -- before the command");
    if (first == argc || !*argv[first])
        throw UsageError("missing command");
    if (!separated && log_level == LogLevel::off)
        log_level = LogLevel::info;
    configure_host_log(log_level, log_path);
    if (session_owner && log_level != LogLevel::off && log_path.empty() &&
        valid_handle(stdio[2]) && stdio[2] != initial_error)
        redirect_host_stderr(stdio[2]);
    const bool trace = log_level == LogLevel::trace;
    if (separated && disable_conpty && fixed_terminal_size)
        throw UsageError("--conpty-size requires auto or conpty terminal mode");
    if (separated && enable_native_relay && disable_native_relay)
        throw UsageError("conflicting --native-relay values");
    if (force_conpty && disable_conpty)
        throw std::runtime_error("--no-conpty conflicts with --conpty or --conpty-script");
    if (enable_native_relay && disable_native_relay)
        throw std::runtime_error("--no-native-relay conflicts with --native-relay");
    if (enable_native_relay && !propagate)
        throw UsageError("--native-relay=on requires --propagation=on");
    const bool native_relay = !disable_native_relay && propagate;

    ConsoleStreams console{};
    ConsoleEndpoints endpoints;
    bool auto_conpty = false;
    if (!force_conpty && !disable_conpty) {
        std::transform(stdio.begin(), stdio.end(), console.begin(), console_handle);
        auto_conpty = endpoints.open(stdio, console);
    }
    const bool conpty = force_conpty || auto_conpty;
    check(SetConsoleCtrlHandler(wait_control, TRUE), "register waiting-host Ctrl+C handler");
    const fs::path target(argv[first]);
    auto executable = target.has_parent_path() || !separated ? fs::absolute(target) : fs::path{};
    fs::path launcher_path;
    const auto own_path = [&]() -> const fs::path & {
        if (launcher_path.empty()) {
            std::wstring path(32768, L'\0');
            const auto length = GetModuleFileNameW(nullptr, path.data(),
                                                   static_cast<DWORD>(path.size()));
            check(length && length < path.size(), "locate launcher executable");
            path.resize(length);
            launcher_path = std::move(path);
        }
        return launcher_path;
    };
    auto state = std::make_unique<AgentState>();
    state->propagate = propagate;
    state->native_relay = native_relay;
    for (size_t i = 0; i < module_overrides.size(); ++i) {
        const auto &option = module_options[i];
        const auto mode = module_overrides[i].value_or(option.default_mode);
        if (mode == ModuleMode::on)
            state->module_policy.on |= bit(option.module);
        else if (mode == ModuleMode::off)
            state->module_policy.off |= bit(option.module);
    }
    USHORT process_machine = IMAGE_FILE_MACHINE_UNKNOWN;
    USHORT native_machine = IMAGE_FILE_MACHINE_UNKNOWN;
    if (IsWow64Process2(GetCurrentProcess(), &process_machine, &native_machine) &&
        native_machine == IMAGE_FILE_MACHINE_ARM64)
        state->module_policy.automatic |= arm_host_modules;
    state->ntdll_base = reinterpret_cast<uintptr_t>(GetModuleHandleW(L"ntdll.dll"));
    if (!conpty && (state->prepares_process() || state->creation_policy())) {
        state->api = resolve_api(*state);
        configure_agent_log(*state, trace);
    }
    std::unique_ptr<void, decltype(&CloseHandle)> object_directory(nullptr, CloseHandle);
    using Handle = std::unique_ptr<void, decltype(&CloseHandle)>;
    Handle job(CreateJobObjectW(nullptr, nullptr), CloseHandle);
    check(job != nullptr, "create process-tree job");
    JOBOBJECT_EXTENDED_LIMIT_INFORMATION limits{};
    limits.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
    check(SetInformationJobObject(job.get(), JobObjectExtendedLimitInformation, &limits, sizeof(limits)),
          "configure job");
    Handle completion(CreateIoCompletionPort(INVALID_HANDLE_VALUE, nullptr, 0, 1), CloseHandle);
    check(completion != nullptr, "create job completion port");
    JOBOBJECT_ASSOCIATE_COMPLETION_PORT association{job.get(), completion.get()};
    check(SetInformationJobObject(job.get(), JobObjectAssociateCompletionPortInformation, &association,
                                  sizeof(association)),
          "associate job completion");
    Pseudoconsole pty;
    std::vector<BYTE> attribute_buffer;
    std::unique_ptr<std::remove_pointer_t<LPPROC_THREAD_ATTRIBUTE_LIST>,
                    decltype(&DeleteProcThreadAttributeList)>
        attribute_list(nullptr, DeleteProcThreadAttributeList);
    if (conpty)
        pty.create(completion.get(), auto_conpty ? endpoints.input : stdio[0],
                   auto_conpty ? endpoints.output : stdio[1], input_script, terminal_size,
                   !fixed_terminal_size);
    auto check_conpty_output = [&] {
        if (const auto error = pty.output_error()) {
            SetLastError(error);
            check(false, "forward ConPTY output");
        }
    };
    std::wstring command;
    if (separated)
        command = command_tail(GetCommandLineW(), first);
    else {
        command = quote(executable.wstring());
        for (int index = first + 1; index < argc; ++index)
            command += L" " + quote(argv[index]);
    }
    if (conpty) {
        // Let a native session host own the console's automatically created
        // handles. It starts the target with explicit inherited stdio, so
        // MSYS may close its own copies without FreeConsole later closing
        // recycled handle values from KernelBase's console state.
        executable = own_path();
        auto session_command = quote(executable.wstring());
        session_command += session_stdio.prepare(
            stdio, auto_conpty ? console : ConsoleStreams{true, true, true});
        session_command += propagate ? L" --propagation=on" : L" --propagation=off";
        session_command += native_relay ? L" --native-relay=on" : L" --native-relay=off";
        std::wstring module_modes;
        for (size_t i = 0; i < module_overrides.size(); ++i) {
            const auto mode = module_overrides[i];
            if (!mode)
                continue;
            if (!module_modes.empty())
                module_modes += L',';
            module_modes += module_options[i].name;
            module_modes += *mode == ModuleMode::on ? L":on" :
                            *mode == ModuleMode::off ? L":off" : L":auto";
        }
        if (!module_modes.empty())
            session_command += L" --modules=" + module_modes;
        session_command += std::wstring(L" --log-level=") +
                           log_names[static_cast<size_t>(log_level)];
        if (host_log_file())
            session_command += L" " + quote(L"--log-file=" + log_path.wstring());
        command = session_command + L" -- " + command;
    }
    STARTUPINFOEXW startup{};
    startup.StartupInfo.cb = conpty ? sizeof(startup) : sizeof(STARTUPINFOW);
    startup.StartupInfo.dwFlags = STARTF_USESTDHANDLES;
    if (conpty) {
        // Explicit null std handles suppress Windows' legacy duplication of
        // the redirected parent's stdio. Console initialization then creates
        // handles for the requested pseudoconsole.
        const DWORD count = session_stdio.has_handles() ? 2 : 1;
        SIZE_T bytes = 0;
        InitializeProcThreadAttributeList(nullptr, count, 0, &bytes);
        attribute_buffer.resize(bytes);
        startup.lpAttributeList =
            reinterpret_cast<LPPROC_THREAD_ATTRIBUTE_LIST>(attribute_buffer.data());
        check(InitializeProcThreadAttributeList(startup.lpAttributeList, count, 0, &bytes),
              "ConPTY attribute list");
        attribute_list.reset(startup.lpAttributeList);
        check(UpdateProcThreadAttribute(startup.lpAttributeList, 0,
                                        PROC_THREAD_ATTRIBUTE_PSEUDOCONSOLE, pty.handle,
                                        sizeof(HPCON), nullptr, nullptr),
              "ConPTY attribute");
        if (session_stdio.has_handles())
            session_stdio.set_inheritance_list(startup.lpAttributeList);
    } else {
        startup.StartupInfo.hStdInput = stdio[0];
        startup.StartupInfo.hStdOutput = stdio[1];
        startup.StartupInfo.hStdError = stdio[2];
    }
    PROCESS_INFORMATION child{};
    bool reserved = false;
    check(create_root(executable.empty() ? nullptr : executable.c_str(), command.data(), startup, conpty,
                      !conpty || session_stdio.has_handles(), state.get(), child, reserved),
          "create suspended root");
    attribute_list.reset();
    session_stdio.close();
    if (conpty)
        pty.connected();
    try {
        check(AssignProcessToJobObject(job.get(), child.hProcess), "assign tree job");
        if (!conpty && state->prepares_process()) {
            bool prepare = native_relay;
            const char *classification = "skipped";
            if (!native_relay) {
                ImageRecord image{};
                const auto status = identify_process(state->api, child.hProcess, image);
                prepare = status >= 0 && image.runtime != RuntimeKind::native &&
                    (state->propagate || selected_hooks(state->modules()) || !image.dynamic_base);
                classification = status < 0 ? "unavailable"
                               : image.runtime == RuntimeKind::msys ? "msys"
                               : image.runtime == RuntimeKind::cygwin ? "cygwin" : "native";
            }
            if (prepare) {
                if (state->enabled(Module::named_objects))
                    object_directory.reset(prepare_ipc_directory(*state));
                inject_root(child.hProcess, *state,
                            allow_legacy_cli ? own_path().parent_path() / L"msys-sandbox-compat-agent.dll"
                                             : fs::path{});
            }
            host_log(LogLevel::info, "[launcher] pid=%lu classification=%s agent=%s\n",
                     child.dwProcessId, classification, prepare ? "prepared" : "skipped");
        } else {
            host_log(LogLevel::info, "[launcher] pid=%lu classification=skipped agent=skipped\n",
                     child.dwProcessId);
        }
        if (reserved)
            check_nt(release_heap_reservation(state->api, child.hProcess, *state),
                     "release MSYS heap window");
        check(::ResumeThread(child.hThread) != static_cast<DWORD>(-1), "resume root");
        CloseHandle(child.hThread);
        child.hThread = nullptr;
        DWORD message = 0;
        ULONG_PTR key = 0;
        LPOVERLAPPED overlapped = nullptr;
        do {
            check(GetQueuedCompletionStatus(completion.get(), &message, &key, &overlapped, INFINITE),
                  "wait process tree");
            if (key == Pseudoconsole::output_failure_key)
                check_conpty_output();
        } while (key != reinterpret_cast<ULONG_PTR>(job.get()) ||
                 message != JOB_OBJECT_MSG_ACTIVE_PROCESS_ZERO);
        DWORD result = 1;
        check(GetExitCodeProcess(child.hProcess, &result), "root exit code");
        pty.close();
        check_conpty_output();
        if (!session_owner)
            host_log(LogLevel::info, "[summary] exit=%lu\n", result);
        CloseHandle(child.hProcess);
        return static_cast<int>(result);
    } catch (...) {
        ::TerminateProcess(child.hProcess, 1);
        job.reset();
        if (child.hThread)
            CloseHandle(child.hThread);
        CloseHandle(child.hProcess);
        throw;
    }
} catch (const UsageError &error) {
    fprintf(stderr, "msys-sandbox-compat: %s\n", error.what());
    fputs(usage, stderr);
    return 2;
} catch (const std::exception &error) {
    host_log(LogLevel::error, "[fatal] %s\n", error.what());
    return 1;
}
