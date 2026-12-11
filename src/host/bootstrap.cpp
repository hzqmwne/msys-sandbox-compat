#include "host.h"
#include "agent_image.h"
#include <psapi.h>

namespace msys_sandbox_compat {
namespace {
struct RootCreation {
    AgentState &state;
    bool &reserved;
};

thread_local RootCreation *root_creation;
CreateUserProcess original_root_create;

NTSTATUS NTAPI apply_root_creation_policy(PHANDLE process, PHANDLE thread, ACCESS_MASK process_access,
                                    ACCESS_MASK thread_access, POBJECT_ATTRIBUTES process_attrs,
                                    POBJECT_ATTRIBUTES thread_attrs, ULONG process_flags,
                                    ULONG thread_flags, PRTL_USER_PROCESS_PARAMETERS parameters,
                                    void *create_info, void *attributes) {
    const auto root = root_creation;
    if (!root)
        return original_root_create(process, thread, process_access, thread_access, process_attrs,
                                    thread_attrs, process_flags, thread_flags, parameters,
                                    create_info, attributes);
    return create_with_policy(root->state, original_root_create, process, thread,
                              process_access, thread_access, process_attrs, thread_attrs,
                              process_flags, thread_flags, parameters, create_info, attributes,
                              root->reserved);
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
                 AgentState *state, PROCESS_INFORMATION &child, bool &reserved) {
    // Keep Win32 in charge of console attachment, handle inheritance and the
    // other creation attributes.
    const auto create = [&] {
        return CreateProcessW(executable, command, nullptr, nullptr, inherit_handles,
                              CREATE_SUSPENDED | (conpty ? EXTENDED_STARTUPINFO_PRESENT : 0),
                              nullptr, nullptr, &startup.StartupInfo, &child);
    };
    if (!state || conpty || !(state->modules() & creation_modules))
        return create();
    auto slot = root_create_slot();
    DWORD protection = 0;
    if (!slot || !VirtualProtect(slot, sizeof(*slot), PAGE_READWRITE, &protection)) {
        host_log(LogLevel::warning, "[warning] root creation policy unavailable\n");
        return create();
    }

    original_root_create = *slot;
    auto entry = reinterpret_cast<PVOID volatile *>(slot);
    RootCreation root{*state, reserved};
    root_creation = &root;
    InterlockedExchangePointer(entry, reinterpret_cast<PVOID>(apply_root_creation_policy));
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

void inject_root(HANDLE process, const AgentState &state, const std::filesystem::path &agent) {
    AgentPayloads resources{};
#ifdef MSYS_SANDBOX_COMPAT_EMBEDDED
    (void)agent;
    for (const auto abi : {ImageAbi::x64, ImageAbi::arm64, ImageAbi::arm64ec}) {
        const auto resource = FindResourceW(nullptr, MAKEINTRESOURCEW(payload_resource_id(abi)),
                                           RT_RCDATA);
        if (resource) {
            const auto handle = LoadResource(nullptr, resource);
            check(handle != nullptr, "load embedded agent DLL");
            resources[payload_index(abi)] = {
                static_cast<const BYTE *>(LockResource(handle)), SizeofResource(nullptr, resource)};
        }
    }
    check_nt(install_process_agent(process, state, resources), "prepare root agent");
#else
#if defined(_M_ARM64EC)
    constexpr auto abi = ImageAbi::arm64ec;
#elif defined(_M_ARM64)
    constexpr auto abi = ImageAbi::arm64;
#else
    constexpr auto abi = ImageAbi::x64;
#endif
    const auto raw = read_agent_file(agent);
    resources[payload_index(abi)] = {raw.data(), raw.size()};
    check_nt(install_process_agent(process, state, resources, true), "prepare external root agent");
#endif
}
} // namespace msys_sandbox_compat
