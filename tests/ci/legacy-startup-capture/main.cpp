#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <psapi.h>
#include <cstdio>
#include <cstdint>
#include <map>
#include <string>

namespace {

const wchar_t *skip_argument(const wchar_t *text)
{
    bool quoted = false;
    while (*text) {
        if (*text == L'"')
            quoted = !quoted;
        else if (!quoted && (*text == L' ' || *text == L'\t'))
            break;
        ++text;
    }
    while (*text == L' ' || *text == L'\t')
        ++text;
    return text;
}

void print_address(FILE *log, HANDLE process, const char *label, uintptr_t address)
{
    MEMORY_BASIC_INFORMATION memory{};
    const auto pointer = reinterpret_cast<void *>(address);
    if (!VirtualQueryEx(process, pointer, &memory, sizeof(memory))) {
        std::fprintf(log, "%s address=%016llx query_error=%lu\n",
                     label, static_cast<unsigned long long>(address), GetLastError());
        return;
    }

    wchar_t file[1024]{};
    const auto base = reinterpret_cast<uintptr_t>(memory.AllocationBase);
    if (memory.Type == MEM_IMAGE && base)
        K32GetMappedFileNameW(process, memory.AllocationBase, file, _countof(file));
    std::fprintf(log, "%s address=%016llx base=%016llx rva=%llx region=%p size=%llx "
                      "state=%lx type=%lx protection=%lx image=%ls\n",
                 label, static_cast<unsigned long long>(address),
                 static_cast<unsigned long long>(base),
                 static_cast<unsigned long long>(base && address >= base ? address - base : 0),
                 memory.BaseAddress, static_cast<unsigned long long>(memory.RegionSize),
                 memory.State, memory.Type, memory.Protect, file);
}

void print_code(FILE *log, HANDLE process, const void *address)
{
    BYTE code[16]{};
    SIZE_T read = 0;
    if (!ReadProcessMemory(process, address, code, sizeof(code), &read))
        return;
    std::fputs("instruction-bytes", log);
    for (size_t i = 0; i < read; ++i)
        std::fprintf(log, " %02x", static_cast<unsigned>(code[i]));
    std::fputc('\n', log);
}

void print_context(FILE *log, HANDLE process, HANDLE thread)
{
    CONTEXT context{};
    context.ContextFlags = CONTEXT_CONTROL | CONTEXT_INTEGER;
    if (!thread || !GetThreadContext(thread, &context)) {
        std::fprintf(log, "context_error=%lu\n", GetLastError());
        return;
    }
#if defined(_M_ARM64)
    const auto ip = context.Pc;
    const auto sp = context.Sp;
    const auto fp = context.Fp;
    std::fprintf(log, "context=arm64 pc=%016llx sp=%016llx fp=%016llx lr=%016llx\n",
                 ip, sp, fp, context.Lr);
    for (unsigned i = 0; i < 29; ++i)
        std::fprintf(log, "x%u=%016llx%c", i, context.X[i], i == 28 ? '\n' : ' ');
    if (context.Lr)
        print_address(log, process, "link", context.Lr);
#else
    const auto ip = context.Rip;
    const auto sp = context.Rsp;
    const auto fp = context.Rbp;
    std::fprintf(log, "context=x64 rip=%016llx rsp=%016llx rbp=%016llx\n", ip, sp, fp);
    std::fprintf(log, "rax=%016llx rbx=%016llx rcx=%016llx rdx=%016llx "
                      "rsi=%016llx rdi=%016llx r8=%016llx r9=%016llx\n",
                 context.Rax, context.Rbx, context.Rcx, context.Rdx,
                 context.Rsi, context.Rdi, context.R8, context.R9);
    std::fprintf(log, "r10=%016llx r11=%016llx r12=%016llx r13=%016llx r14=%016llx r15=%016llx\n",
                 context.R10, context.R11, context.R12, context.R13, context.R14, context.R15);
#endif
    if (ip)
        print_address(log, process, "context-pc", ip);

    uintptr_t stack[96]{};
    SIZE_T read = 0;
    if (!sp)
        return;
    ReadProcessMemory(process, reinterpret_cast<void *>(sp), stack, sizeof(stack), &read);
    for (size_t i = 0; i < read / sizeof(stack[0]); ++i) {
        const auto address = stack[i];
        MEMORY_BASIC_INFORMATION region{};
        if (address > 0xffff &&
            VirtualQueryEx(process, reinterpret_cast<void *>(address), &region, sizeof(region)) &&
            region.Type == MEM_IMAGE &&
            (region.Protect & (PAGE_EXECUTE | PAGE_EXECUTE_READ | PAGE_EXECUTE_READWRITE | PAGE_EXECUTE_WRITECOPY))) {
            std::fprintf(log, "stack_slot=%llx ", static_cast<unsigned long long>(i * sizeof(stack[0])));
            print_address(log, process, "candidate-return", address);
        }
    }
}

struct Process {
    HANDLE handle;
    std::map<DWORD, HANDLE> threads;
    unsigned logged_access_violations = 0;
};

void print_exception(FILE *log, const DEBUG_EVENT &event, Process &process)
{
    const auto &data = event.u.Exception;
    const auto &record = data.ExceptionRecord;
    if (data.dwFirstChance && process.logged_access_violations++ >= 12)
        return;
    std::fprintf(log, "FAULT pid=%lu tid=%lu first=%lu code=%08lx address=%p flags=%08lx\n",
                 event.dwProcessId, event.dwThreadId, data.dwFirstChance, record.ExceptionCode,
                 record.ExceptionAddress, record.ExceptionFlags);
    if (record.NumberParameters >= 2 && record.ExceptionCode == EXCEPTION_ACCESS_VIOLATION) {
        std::fprintf(log, "access=%llu\n", static_cast<unsigned long long>(record.ExceptionInformation[0]));
        print_address(log, process.handle, "fault-target", record.ExceptionInformation[1]);
    }
    print_address(log, process.handle, "fault-pc", reinterpret_cast<uintptr_t>(record.ExceptionAddress));
    print_code(log, process.handle, record.ExceptionAddress);
    print_address(log, process.handle, "cygheap", 0x800000000ULL);
    print_address(log, process.handle, "userheap", 0xa00000000ULL);
    const auto thread = process.threads.find(event.dwThreadId);
    print_context(log, process.handle, thread != process.threads.end() ? thread->second : nullptr);
    std::fflush(log);
}

} // namespace

int wmain(int argc, wchar_t **argv)
{
    if (argc < 3)
        return 2;
    FILE *log = nullptr;
    if (_wfopen_s(&log, argv[1], L"wb") != 0)
        return 3;

    std::wstring command = skip_argument(skip_argument(GetCommandLineW()));
    STARTUPINFOW startup{};
    startup.cb = sizeof(startup);
    startup.dwFlags = STARTF_USESTDHANDLES;
    startup.hStdInput = GetStdHandle(STD_INPUT_HANDLE);
    startup.hStdOutput = GetStdHandle(STD_OUTPUT_HANDLE);
    startup.hStdError = GetStdHandle(STD_ERROR_HANDLE);
    PROCESS_INFORMATION target{};
    if (!CreateProcessW(nullptr, command.data(), nullptr, nullptr, TRUE, DEBUG_PROCESS,
                        nullptr, nullptr, &startup, &target)) {
        std::fprintf(log, "create_error=%lu\n", GetLastError());
        std::fclose(log);
        return 4;
    }
    CloseHandle(target.hThread);
    CloseHandle(target.hProcess);

    std::map<DWORD, Process> processes;
    for (;;) {
        DEBUG_EVENT event{};
        if (!WaitForDebugEvent(&event, 90000)) {
            std::fprintf(log, "debug_wait_error=%lu\n", GetLastError());
            std::fclose(log);
            return 5;
        }
        DWORD disposition = DBG_CONTINUE;
        auto entry = processes.find(event.dwProcessId);
        if (event.dwDebugEventCode == CREATE_PROCESS_DEBUG_EVENT) {
            const auto &info = event.u.CreateProcessInfo;
            auto &process = processes.emplace(event.dwProcessId, Process{info.hProcess, {}}).first->second;
            process.threads.emplace(event.dwThreadId, info.hThread);
            wchar_t image[1024]{};
            DWORD length = _countof(image);
            QueryFullProcessImageNameW(info.hProcess, 0, image, &length);
            std::fprintf(log, "PROCESS pid=%lu base=%p image=%ls\n",
                         event.dwProcessId, info.lpBaseOfImage, image);
            if (info.hFile)
                CloseHandle(info.hFile);
        } else if (event.dwDebugEventCode == LOAD_DLL_DEBUG_EVENT) {
            if (event.u.LoadDll.hFile)
                CloseHandle(event.u.LoadDll.hFile);
        } else if (event.dwDebugEventCode == EXCEPTION_DEBUG_EVENT) {
            const auto code = event.u.Exception.ExceptionRecord.ExceptionCode;
            if (code != EXCEPTION_BREAKPOINT && code != 0x4000001f) {
                if (entry != processes.end() &&
                    (code == EXCEPTION_ACCESS_VIOLATION || !event.u.Exception.dwFirstChance))
                    print_exception(log, event, entry->second);
                disposition = DBG_EXCEPTION_NOT_HANDLED;
            }
        } else if (event.dwDebugEventCode == CREATE_THREAD_DEBUG_EVENT && entry != processes.end()) {
            entry->second.threads.emplace(event.dwThreadId, event.u.CreateThread.hThread);
        } else if (event.dwDebugEventCode == EXIT_THREAD_DEBUG_EVENT && entry != processes.end()) {
            entry->second.threads.erase(event.dwThreadId);
        } else if (event.dwDebugEventCode == EXIT_PROCESS_DEBUG_EVENT) {
            const auto code = event.u.ExitProcess.dwExitCode;
            std::fprintf(log, "EXIT pid=%lu code=%08lx\n", event.dwProcessId, code);
            if (entry != processes.end())
                processes.erase(entry);
        }

        const bool target_exited = event.dwDebugEventCode == EXIT_PROCESS_DEBUG_EVENT &&
                                   event.dwProcessId == target.dwProcessId;
        // The root waits for the workload. Some fork descendants have no matching exit event.
        if (target_exited && !processes.empty()) {
            std::fprintf(log, "unmatched_process_events=%zu\n", processes.size());
            if (!DebugSetProcessKillOnExit(FALSE)) {
                std::fprintf(log, "debug_detach_on_exit_error=%lu\n", GetLastError());
                std::fclose(log);
                return 7;
            }
        }
        if (!ContinueDebugEvent(event.dwProcessId, event.dwThreadId, disposition)) {
            std::fprintf(log, "debug_continue_error=%lu\n", GetLastError());
            std::fclose(log);
            return 6;
        }
        if (target_exited) {
            std::fclose(log);
            return static_cast<int>(event.u.ExitProcess.dwExitCode);
        }
    }
}
