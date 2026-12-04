#include "host.h"
#include "target_image.h"
#include "msys_sandbox_compat/bind_agent_api.h"
#include <cstdarg>
#include <cstdio>
#include <fcntl.h>
#include <io.h>
#include <stdexcept>

namespace msys_sandbox_compat {
namespace {
std::unique_ptr<FILE, decltype(&fclose)> redirected_error(nullptr, fclose);
DiagnosticLog diagnostics;

FILE *host_stderr() { return redirected_error ? redirected_error.get() : stderr; }
}

bool log_enabled(LogLevel level) { return diagnostics.enabled(level); }

HANDLE host_log_file() { return diagnostics.file(); }

void configure_host_log(LogLevel level, const std::filesystem::path &path) {
    check(diagnostics.configure(level, path), "open log file");
}

void host_log(LogLevel level, const char *format, ...) {
    if (!log_enabled(level))
        return;
    va_list args;
    va_start(args, format);
    diagnostics.write(host_stderr(), format, args);
    va_end(args);
}

void configure_agent_log(AgentState &state, bool trace) {
    state.trace = trace;
    state.diagnostic_keep_cygheap = GetEnvironmentVariableW(L"MSYS_SANDBOX_COMPAT_DIAG_KEEP_CYGHEAP", nullptr, 0) != 0;
    state.trace_file = trace ? host_log_file() : nullptr;
    if (!trace)
        return;
    const auto ntdll = GetModuleHandleW(L"ntdll.dll");
    if (!state.api.write_file) {
        state.api.write_file = reinterpret_cast<decltype(state.api.write_file)>(
            GetProcAddress(ntdll, "NtWriteFile"));
        check(state.api.write_file != nullptr, "resolve NtWriteFile");
    }
    if (state.trace_file && !state.api.duplicate_object) {
        state.api.duplicate_object = reinterpret_cast<DuplicateObject>(
            GetProcAddress(ntdll, "NtDuplicateObject"));
        check(state.api.duplicate_object != nullptr, "resolve NtDuplicateObject");
    }
}

void redirect_host_stderr(HANDLE handle) {
    // Keep the original console handle alive. The CRT stream owns a separate
    // non-inheritable copy for messages from the session owner itself.
    HANDLE copy = nullptr;
    const HANDLE self = GetCurrentProcess();
    check(DuplicateHandle(self, handle, self, &copy, 0, FALSE, DUPLICATE_SAME_ACCESS),
          "duplicate session diagnostics handle");
    const int descriptor = _open_osfhandle(reinterpret_cast<intptr_t>(copy), _O_WRONLY | _O_TEXT);
    if (descriptor == -1) {
        CloseHandle(copy);
        throw std::runtime_error("open session diagnostics descriptor");
    }
    redirected_error.reset(_fdopen(descriptor, "w"));
    if (!redirected_error) {
        _close(descriptor);
        throw std::runtime_error("open session diagnostics stream");
    }
    setvbuf(host_stderr(), nullptr, _IONBF, 0);
    // The inherited agent resolves its trace handle from the Win32 process parameters.
    check(SetStdHandle(STD_ERROR_HANDLE, copy), "set session diagnostics handle");
}

void check(bool success, const char *operation) {
    if (!success) {
        const auto error = GetLastError();
        throw std::runtime_error(std::string(operation) + ": Win32 " +
                                 std::to_string(error));
    }
}
void check_nt(NTSTATUS status, const char *operation) {
    if (status < 0) {
        char detail[32];
        snprintf(detail, sizeof(detail), ": NTSTATUS %08lx", static_cast<ULONG>(status));
        throw std::runtime_error(std::string(operation) + detail);
    }
}
NativeApi resolve_api(const AgentState &state) {
    const auto module = GetModuleHandleW(L"ntdll.dll");
    NativeApi api{};
    const auto error = bind_agent_api(state, ImageAbi::x64, false,
                                     [module](const char *name) { return GetProcAddress(module, name); },
                                     api);
    if (error)
        throw std::runtime_error(std::string("could not resolve ") + error);
    api.allocate_ex = reinterpret_cast<AllocateMemoryEx>(
        GetProcAddress(module, "NtAllocateVirtualMemoryEx"));
    return api;
}

NativeApi resolve_target_api(const AgentState &state, const TargetNtdll &target) {
    NativeApi api{};
    const auto error = bind_agent_api(state, target.abi(), state.trace != 0,
                                     [&](const char *name) { return target.entry(name); }, api);
    if (error)
        throw std::runtime_error(std::string("could not resolve target ") + error);
    return api;
}
} // namespace msys_sandbox_compat
