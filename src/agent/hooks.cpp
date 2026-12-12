#ifdef MSYS_SANDBOX_COMPAT_CREATE_LOADER
#include "msys_sandbox_compat/legacy_loader_copy.h"
#endif
#include "agent_runtime.h"
#ifdef MSYS_SANDBOX_COMPAT_TRACE_LEGACY_PERL_MAP
#include "legacy_perl_map_trace.h"
#endif
#include "msys_sandbox_compat/agent_payload.h"

#include "msys_sandbox_compat/object_security.h"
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

namespace {
struct ProcessObjectAttributes {
    explicit ProcessObjectAttributes(const NativeApi &api) : security(api) {}

    NTSTATUS adapt(POBJECT_ATTRIBUTES &input, AgentState &state) {
        if (!input || state.api.read(current_process(), input, &copy, sizeof(copy), nullptr) < 0 ||
            copy.Length != sizeof(copy))
            return status_success;
        const auto status = security.descriptor(copy.SecurityDescriptor, state);
        if (auto replacement = security.adapted_descriptor()) {
            copy.SecurityDescriptor = replacement;
            input = &copy;
        }
        return status;
    }

    SecurityAdaptation security;
    OBJECT_ATTRIBUTES copy;
};
} // namespace

extern "C" __declspec(dllexport) NTSTATUS NTAPI
hook_process(PHANDLE process, PHANDLE thread, ACCESS_MASK process_access, ACCESS_MASK thread_access,
             POBJECT_ATTRIBUTES process_attributes, POBJECT_ATTRIBUTES thread_attributes,
             ULONG process_flags, ULONG thread_flags, PRTL_USER_PROCESS_PARAMETERS parameters,
             void *create_info, void *attributes) {
    auto &state = g_agent_state;
    register_unwind();
    bool owns_reservation = false;
    DiagnosticAddressRange fork_image{};
    NTSTATUS status = status_success;
    auto create_original = [&](POBJECT_ATTRIBUTES process_input, POBJECT_ATTRIBUTES thread_input,
                               void *creation_attributes) {
        return state.api.create_process(
            process, thread, process_access, thread_access, process_input, thread_input,
            process_flags, thread_flags | thread_create_suspended, parameters, create_info,
            creation_attributes);
    };
    auto create = [&](void *creation_attributes) {
        if ((!process_attributes && !thread_attributes) ||
            !state.enabled(Module::process_dacl))
            return create_original(process_attributes, thread_attributes, creation_attributes);

        // MSYS fork supplies the DACL at creation and skips the cold-start setter.
        // Its signal sender must still reopen the target with PROCESS_DUP_HANDLE.
        auto process_input = process_attributes, thread_input = thread_attributes;
        ProcessObjectAttributes process_security(state.api), thread_security(state.api);
        auto adapted = process_security.adapt(process_input, state);
        if (adapted >= 0)
            adapted = thread_security.adapt(thread_input, state);
        return adapted < 0 ? adapted : create_original(process_input, thread_input,
                                                       creation_attributes);
    };
    if (state.enabled(Module::heap_window)) {
        agent_log(state, "child heap preflight");
#ifdef MSYS_SANDBOX_COMPAT_GUARD_PLACEHOLDER_HANDOFF
        if (state.local.relocated_exe.begin && is_runtime_fork(state.api, parameters))
            fork_image = state.local.relocated_exe;
#endif
        HeapReservation reserve(state.api, attributes, fork_image);
#ifdef MSYS_SANDBOX_COMPAT_CREATE_LOADER
        NativeBuffer copy(state.api);
        if (state.enabled(Module::dll_placement) && reserve.attributes() != attributes) {
            const auto original_parameters = parameters;
            parameters = legacy_loader_copy(state.api, copy, parameters);
            if (parameters != original_parameters)
                agent_log(state, "serial loader request applied to child process parameters");
        }
#endif
        status = create(reserve.attributes());
        owns_reservation = reserve.attributes() != attributes;
    } else
        status = create(attributes);
    if (status < 0)
        return status;
#ifdef MSYS_SANDBOX_COMPAT_TRACE_LEGACY_PERL_MAP
    if (owns_reservation && !fork_image.begin)
        report_exe_occupancy(state, *process, state.local.image.image_base, "created_suspended");
#endif
    ImageRecord image{};
    bool wow64 = false;
    auto prepared = status_success;
#if defined(_M_ARM64EC)
    constexpr auto clone_machine = IMAGE_FILE_MACHINE_AMD64;
#elif defined(_M_ARM64)
    constexpr auto clone_machine = IMAGE_FILE_MACHINE_ARM64;
#else
    constexpr auto clone_machine = IMAGE_FILE_MACHINE_UNKNOWN;
#endif
    if (clone_machine || !state.native_relay || owns_reservation || state.trace) {
        prepared = identify_process(state.api, *process, image);
        if (prepared < 0 && state.native_relay &&
            query_wow64_process(state.api, *process, wow64) >= 0 && wow64)
            prepared = status_success;
    }
    const bool related = image.runtime != RuntimeKind::native;
    if (clone_machine && !state.ntdll_base && (related || state.native_relay) && prepared >= 0 &&
        image.machine != clone_machine)
        prepared = status_not_supported;
    if (owns_reservation && prepared >= 0 && !related)
        prepared = status_invalid_image;
    if (prepared < 0) {
        if (owns_reservation || state.native_relay || related)
            goto failed;
        agent_log(state, "child classification unavailable; left uninstrumented",
                  static_cast<ULONG>(prepared));
    } else if (related || state.native_relay) {
        prepared = state.ntdll_base ? install_arm_descendant(*process, state, image.machine)
                                    : clone_agent(*process, state);
        if (prepared < 0)
            goto failed;
        agent_log(state, image.runtime == RuntimeKind::cygwin ? "injected Cygwin child"
                         : related ? "injected MSYS child"
                         : wow64   ? "injected WoW64 relay" : "injected native relay",
                  reinterpret_cast<ULONG_PTR>(*process));
    } else {
        agent_log(state, "native child left uninstrumented", reinterpret_cast<ULONG_PTR>(*process));
    }
    if (owns_reservation) {
#ifdef MSYS_SANDBOX_COMPAT_TRACE_LEGACY_PERL_MAP
        if (!fork_image.begin)
            report_exe_occupancy(state, *process, state.local.image.image_base, "prepared_suspended");
#endif
        prepared = release_heap_reservation(state.api, *process, state, fork_image);
        if (prepared < 0)
            goto failed;
#if defined(MSYS_SANDBOX_COMPAT_TRACE_LEGACY_PERL_MAP) && defined(MSYS_SANDBOX_COMPAT_GUARD_PLACEHOLDER_HANDOFF)
        if (fork_image.begin && !_InterlockedExchange(&state.local.exe_reservation_reported, 1))
            agent_log(state, "verified fork EXE reservation before resume", fork_image.begin, true);
#endif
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
