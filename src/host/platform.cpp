#include "host.h"
#include "target_image.h"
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
namespace {
template <typename Entry>
NativeApi resolve_api_entries(const AgentState &state, ImageAbi abi, Entry entry) {
    NativeApi api{};
#define RESOLVE(field, name)                                                                       \
    api.field = reinterpret_cast<decltype(api.field)>(entry(name));                                \
    if (!api.field)                                                                               \
        throw std::runtime_error("could not resolve " name)
    RESOLVE(allocate, "NtAllocateVirtualMemory");
    RESOLVE(free, "NtFreeVirtualMemory");
    RESOLVE(read, "NtReadVirtualMemory");
    RESOLVE(write, "NtWriteVirtualMemory");
    RESOLVE(protect, "NtProtectVirtualMemory");
    RESOLVE(query_memory, "NtQueryVirtualMemory");
    RESOLVE(query_process, "NtQueryInformationProcess");
    RESOLVE(flush_code, "NtFlushInstructionCache");
    RESOLVE(close, "NtClose");
    const auto modules = state.modules();
    const auto file_images = bit(Module::heap_window) | bit(Module::exe_placement);
    if (modules & file_images) {
        RESOLVE(open_file, "NtOpenFile");
        RESOLVE(unmap_section, "NtUnmapViewOfSection");
    }
    if (modules & (file_images | bit(Module::ipc))) {
        RESOLVE(create_section, "NtCreateSection");
    }
    if (modules & (file_images | bit(Module::dll_placement))) {
        RESOLVE(map_section, "NtMapViewOfSection");
    }
    if (modules & (bit(Module::dll_placement) | bit(Module::exe_placement))) {
        RESOLVE(query_section, "NtQuerySection");
    }
    if (state.enabled(Module::ipc)) {
        RESOLVE(query_object, "NtQueryObject");
        RESOLVE(create_directory, "NtCreateDirectoryObject");
        RESOLVE(create_mutant, "NtCreateMutant");
        RESOLVE(create_event, "NtCreateEvent");
        RESOLVE(create_link, "NtCreateSymbolicLinkObject");
        RESOLVE(create_pipe, "NtCreateNamedPipeFile");
    }
    if (state.enabled(Module::process_dacl)) {
        RESOLVE(set_security, "NtSetSecurityObject");
    }
    if (state.enabled(Module::token_dacl)) {
        RESOLVE(compare_objects, "NtCompareObjects");
        RESOLVE(set_token, "NtSetInformationToken");
    }
    if (modules & acl_modules) {
        RESOLVE(query_token, "NtQueryInformationToken");
    }
    if (state.enabled(Module::token_dacl)) {
        RESOLVE(open_token, "NtOpenProcessToken");
    }
    if (state.enabled(Module::propagation)) {
        RESOLVE(resume, "NtResumeThread");
        RESOLVE(create_process, "NtCreateUserProcess");
        if (abi == ImageAbi::arm64ec) {
            RESOLVE(allocate_ex, "NtAllocateVirtualMemoryEx");
        }
    }
    const auto hooks = selected_hooks(modules);
    if (hooks || state.enabled(Module::exe_placement)) {
        RESOLVE(terminate, "NtTerminateProcess");
    }
    if (hooks && abi == ImageAbi::arm64ec) {
        RESOLVE(add_growable_function_table, "RtlAddGrowableFunctionTable");
    } else if (hooks) {
        RESOLVE(add_function_table, "RtlAddFunctionTable");
    }
#undef RESOLVE
    return api;
}
}

NativeApi resolve_api(const AgentState &state) {
    const auto module = GetModuleHandleW(L"ntdll.dll");
    return resolve_api_entries(state, ImageAbi::x64,
                               [module](const char *name) { return GetProcAddress(module, name); });
}

NativeApi resolve_target_api(const AgentState &state, const TargetNtdll &target) {
    auto api = resolve_api_entries(state, target.abi(), [&](const char *name) { return target.entry(name); });
    if (state.trace) {
        api.write_file = reinterpret_cast<WriteFile>(target.entry("NtWriteFile"));
        if (!api.write_file)
            throw std::runtime_error("could not resolve target NtWriteFile");
        if (state.trace_file) {
            api.duplicate_object = reinterpret_cast<DuplicateObject>(target.entry("NtDuplicateObject"));
            if (!api.duplicate_object)
                throw std::runtime_error("could not resolve target NtDuplicateObject");
        }
    }
    return api;
}
} // namespace msys_sandbox_compat
