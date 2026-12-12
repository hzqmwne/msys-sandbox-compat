#include "agent_runtime.h"
#ifdef MSYS_SANDBOX_COMPAT_TRACE_LEGACY_PERL_MAP
#include "legacy_perl_map_trace.h"
#endif
#include "msys_sandbox_compat/object_security.h"
#include "msys_sandbox_compat/pe_view.h"
#include <intrin.h>
#include <string.h>

using namespace msys_sandbox_compat;

namespace {

#ifndef MSYS_SANDBOX_COMPAT_TRACE_LEGACY_PERL_MAP
bool take_startup_fault_sample(volatile LONG &count)
{
    auto observed = _InterlockedCompareExchange(&count, 0, 0);
    while (observed < 12) {
        const auto previous = _InterlockedCompareExchange(&count, observed + 1, observed);
        if (previous == observed)
            return true;
        observed = previous;
    }
    return false;
}

LONG CALLBACK record_startup_fault(EXCEPTION_POINTERS *exception)
{
    if (!exception || exception->ExceptionRecord->ExceptionCode != EXCEPTION_ACCESS_VIOLATION ||
        !take_startup_fault_sample(g_agent_state.local.startup_fault_count))
        return EXCEPTION_CONTINUE_SEARCH;
    auto &state = g_agent_state;
    const auto &record = *exception->ExceptionRecord;
    const auto pc = reinterpret_cast<ULONG_PTR>(record.ExceptionAddress);
    agent_log(state, "startup fault pid", reinterpret_cast<ULONG_PTR>(NtReadCurrentTebPVOID(0x40)), true);
    agent_log(state, "startup fault pc", pc, true);
    MEMORY_BASIC_INFORMATION region{};
    if (state.api.query_memory(current_process(), record.ExceptionAddress, 0,
                               &region, sizeof(region), nullptr) >= 0) {
        agent_log(state, "startup fault image base", reinterpret_cast<ULONG_PTR>(region.AllocationBase), true);
        agent_log(state, "startup fault image rva",
                  pc - reinterpret_cast<ULONG_PTR>(region.AllocationBase), true);
    }
    if (record.NumberParameters >= 2) {
        agent_log(state, "startup fault access", record.ExceptionInformation[0], true);
        agent_log(state, "startup fault target", record.ExceptionInformation[1], true);
    }
    ULONG_PTR code[2]{};
    SIZE_T received = 0;
    if (state.api.read(current_process(), record.ExceptionAddress, code, sizeof(code), &received) >= 0) {
        agent_log(state, "startup fault code first", code[0], true);
        agent_log(state, "startup fault code second", code[1], true);
    }
    return EXCEPTION_CONTINUE_SEARCH;
}
#endif

} // namespace

void observe_startup_faults(AgentState &state)
{
#ifdef MSYS_SANDBOX_COMPAT_TRACE_LEGACY_PERL_MAP
    (void)state;
#else
    if (!state.ntdll_base || state.local.runtime == RuntimeKind::native ||
        !*reinterpret_cast<void **>(current_peb() + 0x30) ||
        _InterlockedCompareExchange(&state.local.startup_observer_installing, 1, 0))
        return;
    if (!state.api.add_vectored_handler)
        return;
    agent_log(state, "startup fault observer installed",
              state.api.add_vectored_handler(1, record_startup_fault) != nullptr, true);
#endif
}

namespace {
#if defined(_M_ARM64) || defined(_M_ARM64EC)
// The first ARM64EC loader entry receives the native context, before
// the loader converts it into its AMD64-compatible form.
using LoaderContext = ARM64_NT_CONTEXT;
uintptr_t *saved_image_entry(LoaderContext &context) {
    return (context.ContextFlags & CONTEXT_ARM64_INTEGER) == CONTEXT_ARM64_INTEGER
               ? &context.X0 : nullptr;
}
#else
using LoaderContext = CONTEXT;
uintptr_t *saved_image_entry(LoaderContext &context) {
    return (context.ContextFlags & CONTEXT_INTEGER) == CONTEXT_INTEGER ? &context.Rcx : nullptr;
}
#endif

NTSTATUS initialize_child(AgentState &state, BYTE *peb, uintptr_t *saved_entry) {
    auto &api = state.api;
    const auto process = current_process();
    uintptr_t base = 0;
    memcpy(&base, peb + 0x10, sizeof(base));
    ImageRecord image{};
    auto status = identify_executable(api, process, reinterpret_cast<void *>(base), image);
    if (status < 0) {
        bool wow64 = false;
        if (!state.native_relay || query_wow64_process(api, process, wow64) < 0 || !wow64)
            return status;
        // WoW64 calls the native system entry from its AMD64 thunk.
    }

    state.local.runtime = image.runtime;
    auto modules = state.modules_for_image(image.runtime);
    if (modules & acl_modules) {
        const ObjectSecurityContext *security = nullptr;
        status = get_object_security(state, security);
        if (status < 0)
            return status;
        if (!security->compat_sid_bytes)
            modules &= ~acl_modules;
    }
    agent_log(state, "child modules", modules);
    trace_cygheap_window(state, "cygheap occupied during agent preparation pid");
    if (modules & bit(Module::exe_placement)) {
        status = prepare_exe_layout(state, peb, saved_entry, base, image);
        if (status < 0) {
#ifdef MSYS_SANDBOX_COMPAT_TRACE_LEGACY_PERL_MAP
            constexpr NTSTATUS conflicting_addresses = static_cast<NTSTATUS>(0xc0000018);
            if (status == conflicting_addresses) {
                report_exe_occupancy(state, process, state.parent.image_base, "exe_map_failed");
                agent_log(state, "fork EXE layout conflict pid", reinterpret_cast<ULONG_PTR>(
                              NtReadCurrentTebPVOID(0x40)), true);
                agent_log(state, "fork EXE layout original base", base, true);
                agent_log(state, "fork EXE layout requested base", state.parent.image_base, true);
                MEMORY_BASIC_INFORMATION vad{};
                const auto query = api.query_memory(process, reinterpret_cast<void *>(state.parent.image_base),
                                                    0, &vad, sizeof(vad), nullptr);
                if (query >= 0) {
                    agent_log(state, "fork EXE layout conflict VAD type", vad.Type, true);
                    agent_log(state, "fork EXE layout conflict VAD allocation",
                              reinterpret_cast<ULONG_PTR>(vad.AllocationBase), true);
                }
            }
#endif
            return status;
        }
        if ((modules & bit(Module::propagation)) && !state.local.image.image_base)
            capture_parent_image(api, base, state.local.image);
    }
    auto installed = selected_hooks(modules);
    if (!api.map_section_ex)
        installed &= ~bit(HookId::map_view_ex);
#ifdef MSYS_SANDBOX_COMPAT_GUARD_PLACEHOLDER_HANDOFF
    if (state.diagnostic_heap_handoff != DiagnosticHeapHandoff::placeholder ||
        image.runtime == RuntimeKind::native)
        installed &= ~bit(HookId::release_worker_factory_worker);
#endif
#ifdef MSYS_SANDBOX_COMPAT_TRACE_LEGACY_PERL_WORKERS
    if (image.runtime != RuntimeKind::msys || state.diagnostic_heap_handoff != DiagnosticHeapHandoff::placeholder)
        installed &= ~(bit(HookId::create_worker_factory) | bit(HookId::set_worker_factory) |
                       bit(HookId::wait_worker_factory));
#endif
    if (image.runtime != RuntimeKind::native) {
        if (state.diagnostic_heap_handoff == DiagnosticHeapHandoff::open_file && state.enabled(Module::ipc))
            installed |= bit(HookId::pipe_open);
        if (state.diagnostic_heap_handoff == DiagnosticHeapHandoff::map_view ||
            state.diagnostic_heap_handoff == DiagnosticHeapHandoff::dll_entry)
            installed |= bit(HookId::map_view);
    }
    return install_runtime_hooks(state, installed);
}
void reserve_diagnostic_window(AgentState &state, PVOID volatile &reservation,
                               uintptr_t begin, SIZE_T extent) {
    const auto self = current_process();
    const auto pid = reinterpret_cast<ULONG_PTR>(NtReadCurrentTebPVOID(0x40));
    auto *base = reinterpret_cast<void *>(begin);
    auto size = extent;
    const auto status = state.api.allocate(self, &base, 0, &size, MEM_RESERVE, PAGE_NOACCESS);
    if (status < 0) {
        agent_log(state, "heap-handoff reservation skipped pid", pid);
        agent_log(state, "heap-handoff reservation skipped base", begin);
        agent_log(state, "heap-handoff reservation skip status", static_cast<ULONG>(status));
        return;
    }
    if (reinterpret_cast<uintptr_t>(base) != begin || size != extent) {
        size = 0;
        state.api.free(self, &base, &size, MEM_RELEASE);
        agent_log(state, "heap-handoff reservation unexpected range pid", pid);
        return;
    }
    _InterlockedCompareExchangePointer(&reservation, base, nullptr);
    agent_log(state, "heap-handoff reservation owned pid", pid);
    agent_log(state, "heap-handoff reservation owned base", begin);
}

void reserve_diagnostic_heap(AgentState &state) {
    const auto mode = state.diagnostic_heap_handoff;
    const bool split = diagnostic_split_windows(mode);
    if (mode == DiagnosticHeapHandoff::early || state.local.runtime == RuntimeKind::native ||
        (mode == DiagnosticHeapHandoff::open_file && !state.enabled(Module::ipc)) ||
        ((mode == DiagnosticHeapHandoff::fixed_alloc || mode == DiagnosticHeapHandoff::whole_window || split) &&
         !state.enabled(Module::dll_placement)))
        return;

    if (mode == DiagnosticHeapHandoff::placeholder) {
        if (state.enabled(Module::dll_placement))
            reserve_diagnostic_placeholders(state);
        return;
    }

    if (split) {
        const size_t first = mode == DiagnosticHeapHandoff::three_windows ? 0 : 1;
        for (size_t index = first; index < diagnostic_address_range_count; ++index) {
            const auto &range = diagnostic_address_ranges[index];
            reserve_diagnostic_window(state, state.local.diagnostic_windows[index].base,
                                       range.begin, range.end - range.begin);
        }
    } else if (mode == DiagnosticHeapHandoff::whole_window) {
        reserve_diagnostic_window(state, state.local.diagnostic_heap.base, msys_heap_base, msys_heap_extent);
    } else {
        reserve_diagnostic_window(state, state.local.diagnostic_heap.base,
                                   diagnostic_heap_base, diagnostic_heap_extent);
    }
}
} // namespace

bool release_diagnostic_reservation(AgentState &state, PVOID volatile &reservation,
                                    volatile LONG &releasing, const char *match_event) {
    const auto owned = _InterlockedCompareExchangePointer(&reservation, nullptr, nullptr);
    if (!owned || _InterlockedCompareExchange(&releasing, 1, 0))
        return false;

    const auto pid = reinterpret_cast<ULONG_PTR>(NtReadCurrentTebPVOID(0x40));
    if (match_event)
        agent_log(state, match_event, pid);
    auto *base = owned;
    SIZE_T size = 0;
    const auto status = state.api.free(current_process(), &base, &size, MEM_RELEASE);
    if (status < 0) {
        agent_log(state, "heap-handoff reservation release failed pid", pid);
        agent_log(state, "heap-handoff reservation release status", static_cast<ULONG>(status));
        _InterlockedExchange(&releasing, 0);
        return false;
    }
    _InterlockedCompareExchangePointer(&reservation, nullptr, owned);
    if (match_event)
        agent_log(state, "heap-handoff reservation released pid", pid);
    return true;
}

bool release_diagnostic_heap(AgentState &state, const char *match_event) {
    auto &heap = state.local.diagnostic_heap;
    return release_diagnostic_reservation(state, heap.base, heap.releasing, match_event);
}

extern "C" __declspec(dllexport) void NTAPI start_agent(LoaderContext *saved, void *arg2, void *arg3,
                                                        void *arg4) {
    auto &state = g_agent_state;
    auto &api = state.api;
    const auto process = current_process();
    const auto &slot = state.hooks[static_cast<size_t>(HookId::startup)];
    auto entry = reinterpret_cast<void *>(slot.target);
    const auto patch_size = hook_patch_size(slot.instructions);

    // This runs on the initial thread before the original loader body. Restore
    // the entry first so Windows can use it normally for later threads.
    auto status = replace_entry(api, process, entry, state.local.loader_entry, patch_size);
    if (status >= 0)
        status = api.flush_code(process, entry, patch_size);
    if (status >= 0)
        status = saved ? initialize_child(state, current_peb(), saved_image_entry(*saved))
                       : status_invalid_image;
    if (status < 0) {
        api.terminate(process, status);
        __fastfail(FAST_FAIL_FATAL_APP_EXIT);
    }
    trace_cygheap_window(state, "cygheap occupied before original loader pid", true);
    reserve_diagnostic_heap(state);
#ifdef MSYS_SANDBOX_COMPAT_CREATE_LOADER
    if (state.local.runtime == RuntimeKind::msys && state.enabled(Module::dll_placement)) {
        const auto *threads = loader_threads_parameter();
        agent_log(state, "pre-loader LoaderThreads present", threads != nullptr);
        if (threads)
            agent_log(state, "pre-loader LoaderThreads value", *threads);
    }
#endif
#ifdef MSYS_SANDBOX_COMPAT_SINGLE_LOADER
    if (state.local.runtime == RuntimeKind::msys &&
        state.diagnostic_heap_handoff == DiagnosticHeapHandoff::placeholder &&
        state.enabled(Module::dll_placement)) {
        // Run only the initial loader on one thread. Leave explicitly supplied policies alone.
        auto *threads = loader_threads_parameter();
        if (threads && !*threads)
            *threads = 1;
    }
#endif
    reinterpret_cast<decltype(&start_agent)>(entry)(saved, arg2, arg3, arg4);
}
