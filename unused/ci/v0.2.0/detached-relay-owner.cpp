#include "host.h"
#include <cstdio>
#include <stdexcept>

using namespace msys_sandbox_compat;

int wmain(int argc, wchar_t **argv) try {
    if (argc < 2)
        throw std::runtime_error("expected a relay executable");
    using Handle = std::unique_ptr<void, decltype(&CloseHandle)>;
    PVOID sync = nullptr;
    check(DuplicateHandle(GetCurrentProcess(), GetCurrentProcess(), GetCurrentProcess(), &sync,
                          SYNCHRONIZE, TRUE, 0) != FALSE, "duplicate owner synchronization handle");
    const Handle owner(sync, CloseHandle);
    auto command = quote(argv[1]) + L" --wait-for-owner " +
                   std::to_wstring(reinterpret_cast<uintptr_t>(sync));
    for (int i = 2; i < argc; ++i)
        command += L" " + quote(argv[i]);

    STARTUPINFOW startup{};
    startup.cb = sizeof(startup);
    startup.dwFlags = STARTF_USESTDHANDLES;
    startup.hStdInput = GetStdHandle(STD_INPUT_HANDLE);
    startup.hStdOutput = GetStdHandle(STD_OUTPUT_HANDLE);
    startup.hStdError = GetStdHandle(STD_ERROR_HANDLE);
    PROCESS_INFORMATION child{};
    check(CreateProcessW(argv[1], command.data(), nullptr, nullptr, TRUE, CREATE_SUSPENDED,
                         nullptr, nullptr, &startup, &child) != FALSE, "create suspended relay");
    const Handle process(child.hProcess, CloseHandle);
    const Handle thread(child.hThread, CloseHandle);
    try {
        auto state = std::make_unique<AgentState>();
        state->native_relay = 1;
        state->disabled_modules = runtime_modules & ~bit(Module::propagation);
        state->api = resolve_api(*state);
        inject_root(process.get(), bit(HookId::create_process), *state, {});
        check(::ResumeThread(thread.get()) != DWORD(-1), "resume relay");
    } catch (...) {
        ::TerminateProcess(process.get(), 1);
        throw;
    }
    return 0;
} catch (const std::exception &error) {
    std::fprintf(stderr, "Detached relay owner failed: %s\n", error.what());
    return 1;
}
