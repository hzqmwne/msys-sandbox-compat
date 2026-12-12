#include "agent_runtime.h"
#include "msys_sandbox_compat/object_security.h"
#include <intrin.h>
#include <string.h>

using namespace msys_sandbox_compat;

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
    const auto requested = state.modules() &
        (acl_modules | bit(Module::exe_placement) | bit(Module::dll_placement) |
         bit(Module::loader_heap));
    auto status = identify_executable(api, process, reinterpret_cast<void *>(base), image,
                                      requested != 0, state.propagate != 0);
    if (status < 0) {
        bool wow64 = false;
        if (!state.native_relay || query_wow64_process(api, process, wow64) < 0 || !wow64)
            return status;
        // WoW64 uses the native creation entry through its transition layer.
    }
    if (image.owns_child_preparation)
        return status_success;

    state.local.runtime = image.runtime;
    auto modules = image.runtime == RuntimeKind::native ? 0 : requested;
    if (modules & acl_modules) {
        const ObjectSecurityContext *security = nullptr;
        status = get_object_security(state, security);
        if (status < 0)
            return status;
        if (!security->compat_sid_bytes)
            modules &= ~acl_modules;
    }
    if (modules & bit(Module::exe_placement))
        prepare_exe_layout(state, peb, saved_entry, base, image);
    if ((modules & bit(Module::loader_heap)) && !reserve_loader_heap(state))
        modules &= ~bit(Module::loader_heap);
    agent_log(state, "child modules", modules);
    return install_runtime_hooks(state, selected_hooks(modules, state.propagate != 0,
                                                       api.map_section_ex != nullptr));
}
} // namespace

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
    reinterpret_cast<decltype(&start_agent)>(entry)(saved, arg2, arg3, arg4);
}
