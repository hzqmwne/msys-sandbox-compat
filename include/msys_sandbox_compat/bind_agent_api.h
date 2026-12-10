#pragma once

#include "agent.h"
#include "pe_view.h"

namespace msys_sandbox_compat {

template <typename Entry>
const char *bind_agent_api(const AgentState &state, ImageAbi abi, bool trace, Entry entry,
                           NativeApi &result) {
    NativeApi api{};
#define RESOLVE(field, name)                                                                       \
    api.field = reinterpret_cast<decltype(api.field)>(entry(name));                                \
    if (!api.field)                                                                               \
        return name
    RESOLVE(allocate, "NtAllocateVirtualMemory");
    RESOLVE(free, "NtFreeVirtualMemory");
    RESOLVE(read, "NtReadVirtualMemory");
    RESOLVE(write, "NtWriteVirtualMemory");
    RESOLVE(protect, "NtProtectVirtualMemory");
    RESOLVE(query_memory, "NtQueryVirtualMemory");
    RESOLVE(query_process, "NtQueryInformationProcess");
    RESOLVE(flush_code, "NtFlushInstructionCache");
    RESOLVE(close, "NtClose");
#ifdef MSYS_SANDBOX_COMPAT_TRACE_LEGACY_PERL_MAP
    RESOLVE(query_performance_counter, "NtQueryPerformanceCounter");
#endif
#ifdef MSYS_SANDBOX_COMPAT_TRACE_LEGACY_PERL_WORKERS
    RESOLVE(create_worker_factory, "NtCreateWorkerFactory");
    RESOLVE(set_worker_factory, "NtSetInformationWorkerFactory");
    RESOLVE(wait_worker_factory, "NtWaitForWorkViaWorkerFactory");
    RESOLVE(capture_worker_stack, "RtlCaptureStackBackTrace");
#endif
    const auto modules = state.modules();
    const auto file_images = bit(Module::heap_window) | bit(Module::exe_placement);
    if (modules & (file_images | bit(Module::ipc))) {
        RESOLVE(open_file, "NtOpenFile");
    }
    if (modules & file_images) {
        RESOLVE(unmap_section, "NtUnmapViewOfSection");
    }
    if (modules & (file_images | bit(Module::ipc))) {
        RESOLVE(create_section, "NtCreateSection");
    }
    if (modules & (file_images | bit(Module::dll_placement))) {
        RESOLVE(map_section, "NtMapViewOfSection");
    }
    if (modules & bit(Module::dll_placement)) {
        RESOLVE(allocate_ex, "NtAllocateVirtualMemoryEx");
        RESOLVE(create_thread_ex, "NtCreateThreadEx");
        api.map_section_ex = reinterpret_cast<MapSectionEx>(entry("NtMapViewOfSectionEx"));
#ifdef MSYS_SANDBOX_COMPAT_GUARD_PLACEHOLDER_HANDOFF
        if (state.diagnostic_heap_handoff == DiagnosticHeapHandoff::placeholder) {
            RESOLVE(release_worker_factory_worker, "NtReleaseWorkerFactoryWorker");
            RESOLVE(acquire_srw_shared, "RtlAcquireSRWLockShared");
            RESOLVE(release_srw_shared, "RtlReleaseSRWLockShared");
            RESOLVE(acquire_srw_exclusive, "RtlAcquireSRWLockExclusive");
            RESOLVE(release_srw_exclusive, "RtlReleaseSRWLockExclusive");
        }
#endif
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
        RESOLVE(create_file, "NtCreateFile");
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
        if (abi != ImageAbi::x64) {
            RESOLVE(allocate_ex, "NtAllocateVirtualMemoryEx");
        }
    }
    if (abi != ImageAbi::x64) {
        RESOLVE(add_vectored_handler, "RtlAddVectoredExceptionHandler");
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
    const bool allocation_conflicts = (modules & bit(Module::dll_placement)) != 0;
    if (allocation_conflicts) {
        RESOLVE(next_thread, "NtGetNextThread");
        RESOLVE(query_thread, "NtQueryInformationThread");
    }
    if (trace || allocation_conflicts || abi == ImageAbi::arm64ec) {
        RESOLVE(write_file, "NtWriteFile");
        if (state.trace_file || abi == ImageAbi::arm64ec) {
            RESOLVE(duplicate_object, "NtDuplicateObject");
        }
    }
#undef RESOLVE
    result = api;
    return nullptr;
}

} // namespace msys_sandbox_compat
