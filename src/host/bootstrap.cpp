#ifdef MSYS_SANDBOX_COMPAT_CREATE_LOADER
#include "msys_sandbox_compat/legacy_loader_copy.h"
#endif
#include "host.h"
#include "agent_image.h"
#include "target_image.h"
#include "msys_sandbox_compat/agent.h"
#include "msys_sandbox_compat/pe_view.h"
#include <psapi.h>

namespace msys_sandbox_compat {
namespace {
struct RootCreation {
    const AgentState &state;
    bool &reserved;
};

thread_local RootCreation *root_creation;
CreateUserProcess original_root_create;

NTSTATUS NTAPI reserve_root_heaps(PHANDLE process, PHANDLE thread, ACCESS_MASK process_access,
                                    ACCESS_MASK thread_access, POBJECT_ATTRIBUTES process_attrs,
                                    POBJECT_ATTRIBUTES thread_attrs, ULONG process_flags,
                                    ULONG thread_flags, PRTL_USER_PROCESS_PARAMETERS parameters,
                                    void *create_info, void *attributes) {
    const auto root = root_creation;
    if (!root)
        return original_root_create(process, thread, process_access, thread_access, process_attrs,
                                    thread_attrs, process_flags, thread_flags, parameters,
                                    create_info, attributes);
    agent_log(root->state, "root heap preflight");
    HeapReservation reserve(root->state.api, attributes);
#ifdef MSYS_SANDBOX_COMPAT_CREATE_LOADER
    NativeBuffer copy(root->state.api);
    if (root->state.enabled(Module::dll_placement) && reserve.attributes() != attributes) {
        const auto original_parameters = parameters;
        parameters = legacy_loader_copy(root->state.api, copy, parameters);
        if (parameters != original_parameters)
            agent_log(root->state, "serial loader request applied to root process parameters");
    }
#endif
    auto status = original_root_create(process, thread, process_access, thread_access, process_attrs,
                                       thread_attrs, process_flags, thread_flags, parameters,
                                       create_info, reserve.attributes());
    root->reserved = status >= 0 && reserve.attributes() != attributes;
    return status;
}

CreateUserProcess *root_create_slot() {
    const auto module = GetModuleHandleW(L"kernelbase.dll");
    MODULEINFO info{};
    if (!module || !K32GetModuleInformation(GetCurrentProcess(), module, &info, sizeof(info)))
        return nullptr;
    PeView view(module, info.SizeOfImage);
    const auto pe = view.headers();
    if (!pe)
        return nullptr;
    const auto &directory = pe->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT];
    const auto count = directory.Size / sizeof(IMAGE_IMPORT_DESCRIPTOR);
    const auto imports = view.at<IMAGE_IMPORT_DESCRIPTOR>(directory.VirtualAddress, count);
    for (size_t index = 0; imports && index < count && imports[index].Name; ++index) {
        const auto &entry = imports[index];
        const auto module_name = view.string_at(entry.Name);
        if (!module_name || !ascii_equal(module_name, "ntdll.dll") || !entry.OriginalFirstThunk)
            continue;
        for (size_t offset = 0;; offset += sizeof(IMAGE_THUNK_DATA64)) {
            const auto name = view.at<IMAGE_THUNK_DATA64>(entry.OriginalFirstThunk + offset);
            const auto slot = view.at<CreateUserProcess>(entry.FirstThunk + offset);
            if (!name || !slot || !name->u1.AddressOfData)
                break;
            if (IMAGE_SNAP_BY_ORDINAL64(name->u1.Ordinal))
                continue;
            const auto name_text =
                view.string_at(name->u1.AddressOfData + offsetof(IMAGE_IMPORT_BY_NAME, Name));
            if (name_text && ascii_equal(name_text, "NtCreateUserProcess"))
                return const_cast<CreateUserProcess *>(slot);
        }
    }
    return nullptr;
}
} // namespace

BOOL create_root(PCWSTR executable, PWSTR command, STARTUPINFOEXW &startup, bool conpty,
                 bool inherit_handles,
                 const AgentState *state, PROCESS_INFORMATION &child, bool &reserved) {
    // Keep Win32 in charge of console attachment, handle inheritance and the
    // other creation attributes. The inherited relay already handles this call.
    const auto create = [&] {
        return CreateProcessW(executable, command, nullptr, nullptr, inherit_handles,
                              CREATE_SUSPENDED | (conpty ? EXTENDED_STARTUPINFO_PRESENT : 0),
                              nullptr, nullptr, &startup.StartupInfo, &child);
    };
    if (!state || conpty || !state->enabled(Module::heap_window))
        return create();
    auto slot = root_create_slot();
    DWORD protection = 0;
    if (!slot || !VirtualProtect(slot, sizeof(*slot), PAGE_READWRITE, &protection)) {
        host_log(LogLevel::warning, "[warning] root heap preflight unavailable\n");
        return create();
    }

    original_root_create = *slot;
    auto entry = reinterpret_cast<PVOID volatile *>(slot);
    RootCreation root{*state, reserved};
    root_creation = &root;
    InterlockedExchangePointer(entry, reinterpret_cast<PVOID>(reserve_root_heaps));
    const auto created = create();
    const DWORD create_error = created ? ERROR_SUCCESS : GetLastError();
    InterlockedExchangePointer(entry, reinterpret_cast<PVOID>(original_root_create));
    root_creation = nullptr;
    DWORD ignored = 0;
    if (!VirtualProtect(slot, sizeof(*slot), protection, &ignored)) {
        const auto error = GetLastError();
        if (created) {
            ::TerminateProcess(child.hProcess, 1);
            CloseHandle(child.hThread);
            CloseHandle(child.hProcess);
        }
        SetLastError(error);
        return FALSE;
    }
    SetLastError(create_error);
    return created;
}

AgentState *inherited_agent() {
    // An explicit launcher inside an opted-in tree already has the relay.
    // Its CreateProcess call prepares the child; do not inject it a second time.
    const TargetNtdll local(current_process());
    auto entry = reinterpret_cast<const BYTE *>(local.entry("NtCreateUserProcess"));
    if (!entry)
        return nullptr;
    const BYTE *handler = nullptr;
    const auto instructions = local.abi() == ImageAbi::x64 ? HookInstructionSet::x64 : HookInstructionSet::arm64;
    if (instructions == HookInstructionSet::x64) {
        if (entry[0] != 0xe9)
            return nullptr;
        LONG offset = 0;
        memcpy(&offset, entry + 1, sizeof(offset));
        handler = entry + hook_patch_bytes + offset;
    } else {
        uint32_t branch = 0;
        memcpy(&branch, entry, sizeof(branch));
        if ((branch & 0xfc000000u) != 0x14000000u)
            return nullptr;
        const auto offset = static_cast<int32_t>(branch << 6) >> 4;
        handler = entry + offset;
    }
    MEMORY_BASIC_INFORMATION region{};
    if (!VirtualQuery(handler, &region, sizeof(region)))
        return nullptr;
    auto base = static_cast<const BYTE *>(region.AllocationBase);
    if (!VirtualQuery(base, &region, sizeof(region)) || region.State != MEM_COMMIT ||
        (region.Protect & (PAGE_NOACCESS | PAGE_GUARD)))
        return nullptr;
    auto pe = PeView(base, region.RegionSize).headers();
    if (!pe || !pe->OptionalHeader.SizeOfImage ||
        pe->OptionalHeader.SizeOfImage > max_agent_image_size)
        return nullptr;
    size_t size = pe->OptionalHeader.SizeOfImage;
    for (size_t at = 0; at < size;) {
        if (!VirtualQuery(base + at, &region, sizeof(region)) || region.AllocationBase != base ||
            region.State != MEM_COMMIT || (region.Protect & (PAGE_NOACCESS | PAGE_GUARD)))
            return nullptr;
        at = static_cast<const BYTE *>(region.BaseAddress) + region.RegionSize - base;
    }
    PeView view(base, size);
    auto state_rva = view.exported_rva("g_agent_state");
    auto handler_rva = view.entry_rva("hook_process", reinterpret_cast<uintptr_t>(base), local.abi());
    if (!state_rva || !handler_rva || base + handler_rva != handler)
        return nullptr;
    const auto abi_rva = view.exported_rva("g_agent_abi");
    const auto abi = abi_rva ? view.at<uint32_t>(abi_rva) : nullptr;
    check_nt(abi && *abi == agent_abi ? status_success : status_not_supported,
             "inherited relay agent state version");
    auto state = view.at<AgentState>(state_rva);
    if (!state || !state->native_relay || state->self_base != reinterpret_cast<uintptr_t>(base) ||
        state->self_size != size)
        return nullptr;
    auto &slot = state->hooks[static_cast<size_t>(HookId::create_process)];
    return slot.instructions == instructions && slot.target == reinterpret_cast<uintptr_t>(entry) &&
                   slot.handler == reinterpret_cast<uintptr_t>(handler) &&
                   reinterpret_cast<uintptr_t>(state->api.create_process) == slot.trampoline
               ? const_cast<AgentState *>(state)
               : nullptr;
}

void inject_root(HANDLE process, uint32_t installed, const AgentState &host_state,
                 const std::filesystem::path &agent) {
    const TargetNtdll target(process);
    const auto abi = target.abi();
    auto payload = std::make_unique<AgentState>(host_state);
    auto &state = *payload;
    const auto possible = state.enabled(Module::propagation)
                              ? selected_hooks(state.modules())
                              : installed;
#ifdef MSYS_SANDBOX_COMPAT_EMBEDDED
    (void)agent;
    AgentPayloads resources{};
    for (const auto kind : {ImageAbi::x64, ImageAbi::arm64, ImageAbi::arm64ec}) {
        if (kind != abi && (abi == ImageAbi::x64 || !state.enabled(Module::propagation)))
            continue;
        const auto resource = FindResourceW(nullptr, MAKEINTRESOURCEW(payload_resource_id(kind)),
                                            RT_RCDATA);
        if (!resource)
            continue;
        const auto handle = LoadResource(nullptr, resource);
        check(handle != nullptr, "load embedded agent DLL");
        auto &image = resources[payload_index(kind)];
        image = {static_cast<const BYTE *>(LockResource(handle)), SizeofResource(nullptr, resource)};
        if (!image.bytes || !image.size)
            throw std::runtime_error("empty embedded agent DLL");
    }
    const auto &selected = resources[payload_index(abi)];
    if (!selected.size)
        throw std::runtime_error("no embedded agent DLL for the child ABI");
    auto image = load_agent_image(selected.bytes, selected.size, possible, abi);
#else
    auto image = load_agent_image(agent, possible, abi);
#endif

    // Installation calls use the parent ABI. The serialized state uses the child ABI.
    const NativeApi &originals = host_state.api;
    if (abi != ImageAbi::x64)
        state.api = resolve_target_api(state, target);
    if (state.diagnostic_heap_handoff == DiagnosticHeapHandoff::dll_entry) {
        if (abi == ImageAbi::x64)
            state.diagnostic_x64_free = reinterpret_cast<uintptr_t>(state.api.free);
        else if (abi == ImageAbi::arm64ec)
            state.diagnostic_x64_free = target.x64_entry("NtFreeVirtualMemory");
    }
    const auto startup = target.entry("LdrInitializeThunk");
    const auto stack_probe = abi == ImageAbi::arm64ec ? 0 : target.entry("__chkstk");
    check(startup != 0, "loader startup entry");
    check(abi == ImageAbi::arm64ec || stack_probe != 0, "ntdll stack probe");
    state.self_base = allocate_agent_near(originals, process, abi, target.base(), image.mapped.size());
    check(state.self_base != 0, "allocate agent near ntdll");
    state.self_size = static_cast<uint32_t>(image.mapped.size());
#ifdef MSYS_SANDBOX_COMPAT_EMBEDDED
    if (resources[payload_index(ImageAbi::arm64)].size && resources[payload_index(ImageAbi::arm64ec)].size) {
        state.ntdll_base = target.base();
        check_nt(copy_agent_payloads(originals, process, resources, state.payloads),
                 "retain the agent DLLs for descendants");
    }
#endif
    check_nt(install_agent_image(originals, process, abi, state, image, image.mapped.data(),
                                 startup, stack_probe, {}), "stage root initialization");
}
} // namespace msys_sandbox_compat
