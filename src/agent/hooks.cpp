#include "agent_runtime.h"
#include "msys_sandbox_compat/agent_payload.h"

#include "msys_sandbox_compat/pe_view.h"
#include <intrin.h>

using namespace msys_sandbox_compat;

extern "C" {
__declspec(dllexport) AgentState g_agent_state{};
extern __declspec(dllexport) const uint32_t g_agent_abi = agent_abi;
__declspec(dllexport) uintptr_t g_native_chkstk = 0;
#if defined(_M_ARM64EC)
extern __declspec(dllexport) const AgentNativeCalls g_agent_native_calls{};
#endif
#pragma section(".thunks", read, execute)
alignas(4) __declspec(allocate(".thunks"))
__declspec(dllexport) BYTE g_agent_thunks[hook_count][hook_trampoline_bytes] = {{0x90}};
}


NTSTATUS install_runtime_hooks(AgentState &state, uint32_t installed) {
    if (!installed)
        return status_success;
    auto &api = state.api;
    const auto process = current_process();
    void *thunks = g_agent_thunks;
    SIZE_T bytes = sizeof(g_agent_thunks);
    ULONG old = 0, ignored = 0;
    auto status = api.protect(process, &thunks, &bytes, PAGE_READWRITE, &old);
    if (status < 0)
        return status;
    const auto originals = bind_original_calls(state, installed);
    status = install_hooks(api, process, state, installed);
    const auto restored = api.protect(process, &thunks, &bytes, old, &ignored);
    if (status < 0 || restored < 0)
        return status < 0 ? status : restored;
    state.api = originals;
    return status_success;
}

void register_unwind() {
    constexpr LONG pending = 0;
    constexpr LONG registering = 1;
    constexpr LONG registered = 2;
    constexpr size_t peb_process_heap_offset = 0x30;
    auto &state = g_agent_state;
    auto &registration = state.local.unwind_state;
    if (ReadAcquire(&registration) != pending)
        return;

    // The loader can enter a hook before the process heap exists.
    const auto *peb = current_peb();
    if (!*reinterpret_cast<void *const *>(peb + peb_process_heap_offset))
        return;
    if (_InterlockedCompareExchange(&registration, registering, pending) != pending)
        return;

    const PeView image(reinterpret_cast<void *>(state.self_base), state.self_size);
#if defined(_M_ARM64EC)
    const auto table = image.arm64ec_unwind(state.self_base);
    const auto count = table.Size / sizeof(ARM64_RUNTIME_FUNCTION);
    PVOID handle = nullptr;
    const auto added = count && state.api.add_growable_function_table(
        &handle, reinterpret_cast<PRUNTIME_FUNCTION>(state.self_base + table.VirtualAddress),
        static_cast<DWORD>(count), static_cast<DWORD>(count), state.self_base,
        state.self_base + state.self_size) == 0;
#else
    const auto &table = image.headers()->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXCEPTION];
    const auto added = state.api.add_function_table(
        reinterpret_cast<PRUNTIME_FUNCTION>(state.self_base + table.VirtualAddress),
        table.Size / sizeof(RUNTIME_FUNCTION), state.self_base);
#endif
    _InterlockedExchange(&registration, added ? registered : pending);
}

extern "C" __declspec(dllexport) NTSTATUS NTAPI
hook_process(PHANDLE process, PHANDLE thread, ACCESS_MASK process_access, ACCESS_MASK thread_access,
             POBJECT_ATTRIBUTES process_attributes, POBJECT_ATTRIBUTES thread_attributes,
             ULONG process_flags, ULONG thread_flags, PRTL_USER_PROCESS_PARAMETERS parameters,
             void *create_info, void *attributes) {
    auto &state = g_agent_state;
    register_unwind();
    bool owns_reservation = false;
    const auto status = create_with_policy(
        state, state.api.create_process, process, thread, process_access, thread_access,
        process_attributes, thread_attributes, process_flags, thread_flags | thread_create_suspended,
        parameters, create_info, attributes, owns_reservation);
    if (status < 0)
        return status;

    auto prepared = status_success;
    auto runtime = RuntimeKind::native;
    if (!state.native_relay) {
        ImageRecord image{};
        const auto classification = identify_process(state.api, *process, image);
        if (classification >= 0)
            runtime = image.runtime;
        else
            agent_log(state, "child classification unavailable", static_cast<ULONG>(classification));
    }
    if (state.native_relay || runtime != RuntimeKind::native) {
        prepared = install_process_agent(*process, state, state.payloads);
        if (prepared < 0)
            goto failed;
        agent_log(state, "prepared child agent");
    } else {
        agent_log(state, "child agent skipped with native relay off");
    }
    if (owns_reservation) {
        prepared = release_heap_reservation(state.api, *process, state);
        if (prepared < 0)
            goto failed;
    }
    if (!(thread_flags & thread_create_suspended)) {
        prepared = state.api.resume(*thread, nullptr);
        if (prepared < 0)
            goto failed;
    }
    return status;

failed:
    agent_log(state, "child preparation failed", static_cast<ULONG>(prepared));
    state.api.terminate(*process, prepared);
    state.api.close(*thread);
    state.api.close(*process);
    *thread = nullptr;
    *process = nullptr;
    return prepared;
}
