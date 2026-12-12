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
    const auto modules = state.modules();
    const auto file_images = bit(Module::exe_placement);
    const auto map_hooks = bit(Module::dll_placement) | bit(Module::loader_heap);
    if (modules & (file_images | bit(Module::named_objects))) {
        RESOLVE(open_file, "NtOpenFile");
        RESOLVE(create_section, "NtCreateSection");
    }
    if (modules & file_images) {
        RESOLVE(unmap_section, "NtUnmapViewOfSection");
    }
    if (modules & (file_images | map_hooks)) {
        RESOLVE(map_section, "NtMapViewOfSection");
    }
    if (modules & map_hooks) {
        RESOLVE(query_section, "NtQuerySection");
        api.map_section_ex = reinterpret_cast<MapSectionEx>(entry("NtMapViewOfSectionEx"));
    }
    if (state.enabled(Module::named_objects)) {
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
    if (state.propagate) {
        RESOLVE(resume, "NtResumeThread");
        RESOLVE(create_process, "NtCreateUserProcess");
    }
    if (state.enabled(Module::loader_heap) || (state.propagate && abi != ImageAbi::x64)) {
        RESOLVE(allocate_ex, "NtAllocateVirtualMemoryEx");
    }
    const auto hooks = selected_hooks(modules, state.propagate != 0);
    RESOLVE(terminate, "NtTerminateProcess");
    if (hooks && abi == ImageAbi::arm64ec) {
        RESOLVE(add_growable_function_table, "RtlAddGrowableFunctionTable");
    } else if (hooks) {
        RESOLVE(add_function_table, "RtlAddFunctionTable");
    }
    if (trace || abi == ImageAbi::arm64ec) {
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
