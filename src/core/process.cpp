#include "msys_sandbox_compat/agent.h"
#include "msys_sandbox_compat/pe_view.h"
#include "msys_sandbox_compat/native_buffer.h"
#include <string.h>
#include <intrin.h>
#include <type_traits>

namespace msys_sandbox_compat {

namespace {
struct PendingHook {
    HookPlan plan;
    BYTE source[hook_source_bytes];
    size_t source_size;
};

bool same_code(const BYTE *left, const BYTE *right, size_t count) {
    for (size_t i = 0; i < count; ++i)
        if (left[i] != right[i])
            return false;
    return true;
}

NTSTATUS read_hook_source(const NativeApi &api, HANDLE process, uintptr_t address,
                          SIZE_T patch_size, PendingHook &pending) {
    pending.source_size = 0;
    if (address > UINTPTR_MAX - hook_source_bytes)
        return status_not_supported;
    while (pending.source_size < hook_source_bytes) {
        const auto at = address + pending.source_size;
        MEMORY_BASIC_INFORMATION info{};
        auto status = api.query_memory(process, reinterpret_cast<void *>(at), 0, &info,
                                       sizeof(info), nullptr);
        if (status < 0 || info.State != MEM_COMMIT ||
            (info.Protect & (PAGE_NOACCESS | PAGE_GUARD)) ||
            !(info.Protect & (PAGE_EXECUTE_READ | PAGE_EXECUTE_READWRITE | PAGE_EXECUTE_WRITECOPY)))
            break;
        const auto base = reinterpret_cast<uintptr_t>(info.BaseAddress);
        if (base > at || info.RegionSize <= at - base)
            break;
        size_t available = info.RegionSize - (at - base);
        // An entry patch must stay in one protection region. The read may
        // continue across other regions to decode a complete final instruction.
        if (!pending.source_size && available < patch_size)
            return status_not_supported;
        if (available > hook_source_bytes - pending.source_size)
            available = hook_source_bytes - pending.source_size;
        SIZE_T transferred = 0;
        status = api.read(process, reinterpret_cast<void *>(at),
                          pending.source + pending.source_size, available, &transferred);
        if (status < 0 || transferred != available)
            break;
        pending.source_size += available;
    }
    return pending.source_size >= patch_size ? status_success : status_not_supported;
}

} // namespace

uint32_t selected_hooks(uint32_t modules) {
    uint32_t selected = 0;
    if (modules & bit(Module::propagation))
        selected |= bit(HookId::create_process);
    if (modules & bit(Module::ipc))
        selected |= bit(HookId::directory) | bit(HookId::section) | bit(HookId::mutant) |
                    bit(HookId::symbolic_link) | bit(HookId::named_pipe) | bit(HookId::event) |
                    bit(HookId::pipe_open) | bit(HookId::pipe_connect);
    if (modules & bit(Module::dll_placement))
        selected |= bit(HookId::map_view) | bit(HookId::map_view_ex) | bit(HookId::allocate_memory) |
                    bit(HookId::allocate_memory_ex) | bit(HookId::create_thread_ex);
#ifdef MSYS_SANDBOX_COMPAT_GUARD_PLACEHOLDER_HANDOFF
    if (modules & bit(Module::dll_placement))
        selected |= bit(HookId::release_worker_factory_worker);
#endif
#ifdef MSYS_SANDBOX_COMPAT_TRACE_LEGACY_PERL_WORKERS
    // The image loader resolves handler exports only for the selected hook set.
    if (modules & bit(Module::dll_placement))
        selected |= bit(HookId::create_worker_factory) | bit(HookId::set_worker_factory) |
                    bit(HookId::wait_worker_factory);
#endif
    if (modules & bit(Module::process_dacl))
        selected |= bit(HookId::set_security);
    if (modules & bit(Module::token_dacl))
        selected |= bit(HookId::set_token);
    return selected;
}

NativeApi bind_original_calls(const AgentState &state, uint32_t installed) {
    NativeApi api = state.api;
    visit_hooks(api, [&](HookId id, const char *, auto &entry) {
        const auto &slot = state.hooks[static_cast<size_t>(id)];
        if (slot.target) {
            const auto address = installed & bit(id) ? slot.trampoline : slot.target;
            entry = reinterpret_cast<std::remove_reference_t<decltype(entry)>>(address);
        }
    });
    return api;
}

NTSTATUS replace_entry(const NativeApi &api, HANDLE process, void *entry, const BYTE *code,
                       SIZE_T patch_size) {
    PVOID region = entry;
    SIZE_T extent = patch_size;
    ULONG protection = 0, ignored = 0;
    auto status = api.protect(process, &region, &extent, PAGE_EXECUTE_READWRITE, &protection);
    if (status < 0)
        return status;
    SIZE_T transferred = 0;
    status = api.write(process, entry, code, patch_size, &transferred);
    const auto restored = api.protect(process, &region, &extent, protection, &ignored);
    if (status < 0 || restored < 0)
        return status < 0 ? status : restored;
    return transferred == patch_size ? status_success : status_unsuccessful;
}

NTSTATUS install_hooks(const NativeApi &api, HANDLE process, const AgentState &state,
                        uint32_t installed, BYTE *loader_entry) {
    // The target is suspended or executing only the initial startup routine.
    // Its caller terminates the new process on partial installation.
    // Keep batch storage off MSYS secondary-thread stacks. Each child's own
    // entry bytes are read again; no predecessor addresses are cloned blindly.
    NativeBuffer storage(api, sizeof(PendingHook) * hook_count);
    auto pending = storage.as<PendingHook>();
    if (!pending)
        return status_unsuccessful;
    for (size_t index = 0; index < hook_count; ++index) {
        if (!(installed & (1u << index)))
            continue;
        const auto &hook = state.hooks[index];
        auto &item = pending[index];
        auto status = read_hook_source(api, process, hook.target, hook_patch_size(hook.instructions), item);
        if (status < 0)
            return status;
        const HookRequest request{hook.target, hook.handler, hook.trampoline, item.source,
                                  item.source_size, hook.instructions};
        auto error = plan_inline_hook(request, item.plan);
        if (error != HookPlanError::none) {
            agent_log(state, "hook plan rejected", (index << 8) | static_cast<size_t>(error));
            return status_not_supported;
        }
    }
    // Write all trampolines before exposing any handler to the target process.
    for (size_t index = 0; index < hook_count; ++index) {
        if (!(installed & (1u << index)))
            continue;
        auto status = api.write(process, reinterpret_cast<void *>(state.hooks[index].trampoline),
                                pending[index].plan.trampoline, hook_trampoline_bytes, nullptr);
        if (status < 0)
            return status;
    }
    for (size_t index = 0; index < hook_count; ++index) {
        if (!(installed & (1u << index)))
            continue;
        auto &item = pending[index];
        const auto &hook = state.hooks[index];
        const auto patch_size = hook_patch_size(hook.instructions);
        BYTE current[hook_source_bytes]{};
        size_t verify = item.plan.consumed;
        if (verify < patch_size)
            verify = patch_size;
        SIZE_T transferred = 0;
        auto status =
            api.read(process, reinterpret_cast<void *>(hook.target), current, verify, &transferred);
        if (status < 0 || transferred != verify || !same_code(current, item.source, verify))
            return status < 0 ? status : status_not_supported;
        if (loader_entry && index == static_cast<size_t>(HookId::startup)) {
            status = api.write(process, loader_entry, current, patch_size, &transferred);
            if (status < 0 || transferred != patch_size)
                return status < 0 ? status : status_unsuccessful;
        }
        status = replace_entry(api, process, reinterpret_cast<void *>(hook.target), item.plan.patch,
                               patch_size);
        if (status < 0)
            return status;
    }
    return api.flush_code(process, nullptr, 0);
}

static ULONG section_protection(DWORD flags) {
    if (flags & IMAGE_SCN_MEM_EXECUTE)
        return flags & IMAGE_SCN_MEM_WRITE ? PAGE_EXECUTE_READWRITE : PAGE_EXECUTE_READ;
    return flags & IMAGE_SCN_MEM_WRITE ? PAGE_READWRITE : PAGE_READONLY;
}

NTSTATUS protect_agent(const NativeApi &api, HANDLE process, const void *image, AgentState &state) {
    const PeView view(image, state.self_size);
    const auto pe = view.headers();
    if (!pe)
        return status_invalid_image;
    const auto sections = view.sections(*pe);
    if (!sections)
        return status_invalid_image;
    for (WORD index = 0; index < pe->FileHeader.NumberOfSections; ++index) {
        PVOID region = reinterpret_cast<void *>(state.self_base + sections[index].VirtualAddress);
        SIZE_T extent = sections[index].Misc.VirtualSize;
        if (!extent)
            continue;
        ULONG previous = 0;
        auto status = api.protect(process, &region, &extent,
                                  section_protection(sections[index].Characteristics), &previous);
        if (status < 0)
            return status;
    }
    return status_success;
}

NTSTATUS stage_startup(const NativeApi &api, HANDLE process, const AgentState &state,
                        AgentState *remote, const ParentStartData &parent) {
    NativeBuffer storage(api, sizeof(ProcessState));
    auto local = storage.as<ProcessState>();
    if (!local)
        return status_unsuccessful;
    auto status = api.write(process, &remote->local, local, sizeof(*local), nullptr);
    if (status < 0)
        return status;
    status = api.write(process, &remote->parent, &parent, sizeof(parent), nullptr);
    if (status < 0)
        return status;
    if (state.trace_file) {
        HANDLE child_file = nullptr;
        const auto duplicated = api.duplicate_object(current_process(), state.trace_file, process,
                                                      &child_file, 0, 0, DUPLICATE_SAME_ACCESS);
        if (duplicated < 0) {
            agent_log(state, "child trace file unavailable", static_cast<ULONG>(duplicated));
            const uint32_t off = 0;
            status = api.write(process, &remote->trace, &off, sizeof(off), nullptr);
            if (status < 0)
                return status;
        }
        status = api.write(process, &remote->trace_file, &child_file, sizeof(child_file), nullptr);
        if (status < 0)
            return status;
    }
    const auto child_api = bind_original_calls(state, 0);
    status = api.write(process, &remote->api, &child_api, sizeof(child_api), nullptr);
    if (status < 0)
        return status;
    return install_hooks(api, process, state, bit(HookId::startup), remote->local.loader_entry);
}

NTSTATUS clone_agent(HANDLE process, AgentState &source) {
    auto &api = source.api;
    PVOID remote = reinterpret_cast<void *>(source.self_base);
    SIZE_T size = source.self_size;
    NTSTATUS status;
#if defined(_M_ARM64EC)
    if (!api.allocate_ex)
        return status_not_supported;
    MEM_EXTENDED_PARAMETER ec{};
    ec.Type = MemExtendedParameterAttributeFlags;
    ec.ULong64 = MEM_EXTENDED_PARAMETER_EC_CODE;
    status = api.allocate_ex(process, &remote, &size, MEM_RESERVE,
                             PAGE_EXECUTE_READ | PAGE_TARGETS_INVALID, &ec, 1);
    if (status >= 0) {
        if (reinterpret_cast<uintptr_t>(remote) != source.self_base)
            return status_unsuccessful;
        status = api.allocate(process, &remote, 0, &size, MEM_COMMIT, PAGE_READWRITE);
    }
#else
    status = api.allocate(process, &remote, 0, &size, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
#endif
    if (status < 0 || reinterpret_cast<uintptr_t>(remote) != source.self_base)
        return status < 0 ? status : status_unsuccessful;
    // Preserve the agent's relocated addresses. The child rebuilds its own
    // runtime hooks before Windows initializes its imports.
    status = api.write(process, remote, reinterpret_cast<void *>(source.self_base),
                       source.self_size, nullptr);
    if (status < 0)
        return status;
    status = stage_startup(api, process, source, &source, source.local.image);
    if (status < 0)
        return status;
    return protect_agent(api, process, reinterpret_cast<void *>(source.self_base), source);
}

void agent_log(const AgentState &state, const char *event, ULONG_PTR number) {
    agent_log(state, event, number, false);
}

void agent_log(const AgentState &state, const char *event, ULONG_PTR number, bool diagnostic) {
    if ((!state.trace && !diagnostic) || !state.api.write_file)
        return;
    char line[160];
    size_t used = 0;
    const char prefix[] = "[agent] ";
    for (char c : prefix)
        if (c)
            line[used++] = c;
    while (*event && used < 110)
        line[used++] = *event++;
    line[used++] = ' ';
    constexpr char digits[] = "0123456789abcdef";
    for (int shift = 60; shift >= 0; shift -= 4)
        line[used++] = digits[(number >> shift) & 15];
    line[used++] = '\n';
    HANDLE error = state.trace_file;
    if (!error) {
        // Read stderr from this process so fork and redirection use the live value.
        auto peb = current_peb();
        auto parameters = *reinterpret_cast<BYTE **>(peb + 0x20);
        error = *reinterpret_cast<HANDLE *>(parameters + 0x30);
    }
    IO_STATUS_BLOCK io{};
    state.api.write_file(error, nullptr, nullptr, nullptr, &io, line, static_cast<ULONG>(used),
                         nullptr, nullptr);
}

} // namespace msys_sandbox_compat
