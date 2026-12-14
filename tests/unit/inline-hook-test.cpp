#include "msys_sandbox_compat/agent_payload.h"
#include "msys_sandbox_compat/pe_view.h"
#include "msys_sandbox_compat/runtime_names.h"
#include <cstdio>
#include <filesystem>
#include <fstream>
#include <vector>
#include <cstring>
#include <memory>
#include <string>

using namespace msys_sandbox_compat;
namespace {
int failures = 0;
void check(bool pass, const char *name) {
    std::printf("%s pass=%d\n", name, pass);
    failures += !pass;
}
NativeApi native_api() {
    NativeApi api{};
    auto module = GetModuleHandleW(L"ntdll.dll");
#define RESOLVE(field, symbol)                                                                     \
    api.field = reinterpret_cast<decltype(api.field)>(GetProcAddress(module, symbol))
    RESOLVE(allocate, "NtAllocateVirtualMemory");
    RESOLVE(free, "NtFreeVirtualMemory");
    RESOLVE(read, "NtReadVirtualMemory");
    RESOLVE(write, "NtWriteVirtualMemory");
    RESOLVE(protect, "NtProtectVirtualMemory");
    RESOLVE(query_memory, "NtQueryVirtualMemory");
    RESOLVE(flush_code, "NtFlushInstructionCache");
    RESOLVE(open_file, "NtOpenFile");
    RESOLVE(create_section, "NtCreateSection");
    RESOLVE(map_section, "NtMapViewOfSection");
    RESOLVE(unmap_section, "NtUnmapViewOfSection");
    RESOLVE(close, "NtClose");
#undef RESOLVE
    return api;
}

constexpr ULONG_PTR memory_reserve = 0x20007;
struct Attribute {
    ULONG_PTR type;
    SIZE_T size;
    const void *value;
    SIZE_T *returned;
};
struct AttributeList {
    SIZE_T bytes;
    Attribute entries[71];
};
struct CreateInfo {
    SIZE_T size;
    ULONG state;
    BYTE payload[0x58 - sizeof(SIZE_T) - sizeof(ULONG)];
};
static_assert(sizeof(CreateInfo) == 0x58);
int create_attempts = 0;
bool force_conflict = false;
bool create_attributes_pass = false;
AttributeList *original_list = nullptr;

NTSTATUS NTAPI capture_creation(PHANDLE, PHANDLE, ACCESS_MASK, ACCESS_MASK, POBJECT_ATTRIBUTES,
                                 POBJECT_ATTRIBUTES, ULONG, ULONG, PRTL_USER_PROCESS_PARAMETERS,
                                 void *info, void *list) {
    ++create_attempts;
    const auto attributes = static_cast<const AttributeList *>(list);
    auto &state = *static_cast<CreateInfo *>(info);
    if (attributes == original_list) {
        create_attributes_pass &= state.state == 0 && state.payload[0] == 0x4e;
        return status_success;
    }
    const auto &tail = attributes->entries[70];
    const uintptr_t expected[]{0x100000000ULL, 0xf00000000ULL};
    create_attributes_pass &= attributes->bytes == original_list->bytes + sizeof(Attribute) &&
        !memcmp(attributes->entries, original_list->entries, 70 * sizeof(Attribute)) &&
        tail.type == memory_reserve && tail.size == sizeof(expected) && !tail.returned &&
        !memcmp(tail.value, expected, sizeof(expected));
    if (force_conflict) {
        state.state = 3;
        state.payload[0] = 0;
        return status_conflicting_addresses;
    }
    return status_success;
}

void creation_attributes() {
    auto state = std::make_unique<AgentState>();
    state->api = native_api();
    state->module_policy.off = bit(Module::serial_loader) | bit(Module::process_dacl);
    AttributeList input{};
    original_list = &input;
    input.bytes = sizeof(SIZE_T) + 70 * sizeof(Attribute);
    input.entries[69] = {0x20005, 4, nullptr, nullptr};
    const auto create = [&](bool conflict, bool reserved_expected, int attempts_expected) {
        CreateInfo info{sizeof(CreateInfo), 0, {0x4e}};
        create_attempts = 0;
        force_conflict = conflict;
        create_attributes_pass = true;
        bool reserved = false;
        return create_with_policy(*state, capture_creation, nullptr, nullptr, 0, 0, nullptr,
                                  nullptr, 0, 0, nullptr, &info, &input, reserved) == status_success &&
            create_attributes_pass && reserved == reserved_expected &&
            create_attempts == attempts_expected;
    };
    check(create(false, true, 1), "extend-70-creation-attributes-without-image-preflight");
    check(create(true, false, 2), "retry-once-restores-create-info-and-caller-attributes");
    input.entries[0] = {memory_reserve, 0, nullptr, nullptr};
    check(create(false, false, 1), "preserve-caller-creation-reservation");
}

uintptr_t attempted_base;
NTSTATUS NTAPI capture_allocation(HANDLE, PVOID *address, ULONG_PTR, PSIZE_T, ULONG, ULONG) {
    attempted_base = reinterpret_cast<uintptr_t>(*address);
    return status_success;
}

void agent_window() {
    static_assert(loader_window_base == 0x200000000ULL);
    NativeApi api{};
    api.allocate = capture_allocation;
    constexpr auto end = 0x1000000000ULL;
    constexpr size_t distance = 0x1000000;
    // The first candidate crosses into the protected interval by one byte.
    const auto base = allocate_agent_near(api, current_process(), ImageAbi::x64,
                                         0x100000000ULL + distance - 0x10000, 0x10001);
    check(base == attempted_base && base == 0x100000000ULL - 0x20000,
          "agent-image-skips-base-whose-tail-overlaps-window");
    const auto above = allocate_agent_near(api, current_process(), ImageAbi::x64,
                                          end + distance, 0x10001);
    check(above == end && attempted_base == end, "agent-image-upper-window-boundary");
}

AllocateMemory original_allocate;
HANDLE observed_process;
unsigned target_reservations;

NTSTATUS NTAPI count_target_reservations(HANDLE process, PVOID *base, ULONG_PTR zero, PSIZE_T size,
                                         ULONG type, ULONG protection) {
    const auto status = original_allocate(process, base, zero, size, type, protection);
    if (status >= 0 && process == observed_process && (type & MEM_RESERVE))
        ++target_reservations;
    return status;
}

void install_at_a_different_address(const wchar_t *program, const wchar_t *agent) {
    std::ifstream dll(std::filesystem::path(agent), std::ios::binary | std::ios::ate);
    const auto size = static_cast<std::streamoff>(dll.tellg());
    if (size <= 0) {
        check(false, "read-agent-for-independent-placement");
        return;
    }
    std::vector<BYTE> raw(static_cast<size_t>(size));
    dll.seekg(0);
    if (!dll.read(reinterpret_cast<char *>(raw.data()), size)) {
        check(false, "read-agent-for-independent-placement");
        return;
    }
    auto command = std::wstring(L"\"") + program + L"\" --loader-threads 0";
    STARTUPINFOW startup{};
    startup.cb = sizeof(startup);
    PROCESS_INFORMATION child{};
    if (!CreateProcessW(program, command.data(), nullptr, nullptr, FALSE, CREATE_SUSPENDED,
                        nullptr, nullptr, &startup, &child)) {
        check(false, "start-suspended-placement-target");
        return;
    }
    auto source = std::make_unique<AgentState>();
    source->api = native_api();
    source->module_policy.off = runtime_modules;
    source->ntdll_base = reinterpret_cast<uintptr_t>(GetModuleHandleW(L"ntdll.dll"));
    source->self_base = allocate_agent_near(source->api, child.hProcess, ImageAbi::x64,
                                            source->ntdll_base, raw.size());
    source->propagate = 1;
    original_allocate = source->api.allocate;
    observed_process = child.hProcess;
    target_reservations = 0;
    source->api.allocate = count_target_reservations;
    AgentPayloads payloads{};
    payloads[payload_index(ImageAbi::x64)] = {raw.data(), raw.size()};
    DWORD exit_code = 1;
    const bool pass = source->self_base &&
        install_process_agent(child.hProcess, *source, payloads, true) >= 0 &&
        ::ResumeThread(child.hThread) != DWORD(-1) &&
        WaitForSingleObject(child.hProcess, 10000) == WAIT_OBJECT_0 &&
        GetExitCodeProcess(child.hProcess, &exit_code) && !exit_code;
    if (!pass)
        ::TerminateProcess(child.hProcess, 1);
    CloseHandle(child.hThread);
    CloseHandle(child.hProcess);
    check(pass, "install-when-parent-agent-address-is-occupied-in-child");
    check(pass && target_reservations == 1, "installed-code-and-payload-share-one-reservation");
}

void module_defaults() {
    auto state = std::make_unique<AgentState>();
    const auto serial = bit(Module::serial_loader);
    const auto heap = bit(Module::loader_heap);
    check(!(state->modules() & (serial | heap)), "module-defaults-x64-host");
    state->module_policy.automatic |= arm_host_modules;
#if defined(_M_ARM64EC)
    constexpr bool serial_auto = true;
#else
    constexpr bool serial_auto = false;
#endif
    check(state->enabled(Module::loader_heap) &&
              ((state->creation_policy() & serial) != 0) == serial_auto,
          "module-defaults-arm-host");
    state->module_policy.off = serial | heap;
    check(!(state->modules() & (serial | heap)), "module-explicit-off-on-arm-host");
    state->module_policy = {serial | heap};
    check(state->enabled(Module::loader_heap) && (state->creation_policy() & serial),
          "module-explicit-on-on-x64-host");

    constexpr auto native = RuntimeKind::native;
    constexpr auto dll = bit(Module::dll_placement);
    constexpr auto process = bit(Module::process_dacl);
    for (auto runtime : {native, RuntimeKind::msys, RuntimeKind::cygwin}) {
        state->module_policy = {};
        check(state->local_policy(runtime) == (runtime == native ? 0 : local_modules & ~heap),
              "local-auto-by-runtime");
        state->module_policy.on = local_modules | creation_modules | serial;
        check(state->local_policy(runtime) == local_modules &&
                  state->creation_policy() == (creation_modules | serial), "explicit-on-by-scope");
        state->module_policy.off = state->module_policy.on;
        check(!state->local_policy(runtime) && !state->creation_policy(), "explicit-off-by-scope");
    }
    state->module_policy = {heap};
    for (auto off : {0u, dll}) {
        state->module_policy.off = off;
        check(state->local_policy(native) == heap &&
                  (selected_hooks(state->local_policy(native)) & bit(HookId::map_view)) &&
                  (state->creation_policy() & process), "native-heap-only-keeps-map-and-creation");
        check(state->local_policy(RuntimeKind::msys) == (local_modules & ~off) &&
                  state->local_policy(native) == heap, "local-selection-preserves-descendant-policy");
    }
    state->module_policy = {dll};
    check(state->local_policy(native) == dll &&
              !(selected_hooks(dll) & bit(HookId::allocate)), "native-dll-only-no-heap");

    auto parent = [](const wchar_t *path) { return runtime_parent(RuntimeKind::native, path, wcslen(path)); };
    check(parent(L"msys-test") && parent(L"cygwin1S-test") && parent(L"session-2-cygwin1S-test") &&
              !parent(L"session-2-other") && !parent(L"msys-test\\other") && !parent(L"other"),
          "native-runtime-parent-names");
    auto pipe = [](RuntimeKind runtime, const wchar_t *path) {
        return absolute_pipe_prefix(runtime, path, wcslen(path)) != 0;
    };
    const auto msys = L"\\Device\\NamedPipe\\msys-test";
    const auto cygwin = L"\\??\\pipe\\cygwin-test";
    check(pipe(native, msys) && pipe(native, cygwin) && !pipe(native, L"\\??\\pipe\\other") &&
              !pipe(native, L"\\other\\msys-test") && !pipe(RuntimeKind::msys, cygwin) &&
              !pipe(RuntimeKind::cygwin, msys), "runtime-specific-pipe-names");
}

void serial_parameters() {
    auto state = std::make_unique<AgentState>();
    state->api = native_api();
    alignas(void *) BYTE data[0x480]{};
    auto input = reinterpret_cast<PRTL_USER_PROCESS_PARAMETERS>(data);
    auto fields = reinterpret_cast<ULONG *>(data);
    fields[0] = fields[1] = sizeof(data);
    fields[2] = 1;
    auto &threads = fields[0x40c / sizeof(ULONG)];
    auto runtime = reinterpret_cast<UNICODE_STRING *>(data + 0xe0);
    runtime->Buffer = reinterpret_cast<PWSTR>(data + 0x448);
    runtime->MaximumLength = runtime->Length = 3;
    data[0x449] = 0xff;
    wchar_t external[] = L"external";
    input->CommandLine = {16, 18, external};
    BYTE original[sizeof(data)];
    memcpy(original, data, sizeof(data));
    NativeBuffer copy(state->api);
    auto result = serial_loader_parameters(*state, copy, input);
    auto bytes = reinterpret_cast<BYTE *>(result);
    auto moved = reinterpret_cast<UNICODE_STRING *>(bytes + 0xe0);
    check(result != input && !memcmp(original, data, sizeof(data)) &&
              *reinterpret_cast<ULONG *>(bytes + 0x40c) == 1 &&
              moved->Buffer == reinterpret_cast<PWSTR>(bytes + 0x448) &&
              !memcmp(moved->Buffer, runtime->Buffer, 3) && result->CommandLine.Buffer == external,
          "serial-loader-private-copy-opaque-payload");
    for (ULONG value : {1u, 4u}) {
        threads = value;
        NativeBuffer unused(state->api);
        check(serial_loader_parameters(*state, unused, input) == input && !unused && threads == value,
              "serial-loader-caller-value");
    }
    threads = 0;
    fields[2] = 0;
    NativeBuffer unused(state->api);
    check(serial_loader_parameters(*state, unused, input) == input && !unused,
          "serial-loader-unnormalized");
    fields[2] = 1;
    runtime->Buffer = reinterpret_cast<PWSTR>(data + sizeof(data) - 2);
    check(serial_loader_parameters(*state, unused, input) == input && !threads,
          "serial-loader-truncated-payload");
}

constexpr uintptr_t preferred_exe_base = 0x170000000;
int exe_map_attempts = 0;

void preferred_exe_conflict() {
    auto state = std::make_unique<AgentState>();
    state->api = native_api();
    state->api.query_process = [](HANDLE, PROCESSINFOCLASS, void *output, ULONG, PULONG) -> NTSTATUS {
        constexpr wchar_t path[] = L"\\Device\\Test\\target.exe";
        auto name = static_cast<UNICODE_STRING *>(output);
        name->Buffer = reinterpret_cast<PWSTR>(name + 1);
        name->Length = sizeof(path) - sizeof(wchar_t);
        memcpy(name->Buffer, path, sizeof(path));
        return status_success;
    };
    state->api.open_file = [](PHANDLE file, ACCESS_MASK, POBJECT_ATTRIBUTES, PIO_STATUS_BLOCK,
                              ULONG, ULONG) -> NTSTATUS {
        *file = reinterpret_cast<HANDLE>(1);
        return status_success;
    };
    state->api.create_section = [](PHANDLE section, ACCESS_MASK, POBJECT_ATTRIBUTES,
                                   PLARGE_INTEGER, ULONG, ULONG, HANDLE) -> NTSTATUS {
        *section = reinterpret_cast<HANDLE>(2);
        return status_success;
    };
    state->api.close = [](HANDLE) -> NTSTATUS { return status_success; };
    state->api.map_section = [](HANDLE, HANDLE, PVOID *address, ULONG_PTR, SIZE_T, PLARGE_INTEGER,
                                PSIZE_T, ULONG, ULONG, ULONG) -> NTSTATUS {
        if (*address == reinterpret_cast<PVOID>(preferred_exe_base))
            ++exe_map_attempts;
        return static_cast<NTSTATUS>(0xc0000018); // STATUS_CONFLICTING_ADDRESSES
    };
    constexpr uintptr_t original = 0x180000000;
    uintptr_t base = original;
    BYTE peb[64]{};
    memcpy(peb + 0x10, &base, sizeof(base));
    ImageRecord image{0x4000, 0x1000, false, RuntimeKind::msys, preferred_exe_base};
    CONTEXT saved{};
    saved.ContextFlags = CONTEXT_INTEGER;
    saved.Rcx = base + image.entry_rva;
    prepare_exe_layout(*state, peb, &saved.Rcx, base, image);
    check(exe_map_attempts == 1 && base == original &&
              !memcmp(peb + 0x10, &original, sizeof(original)) &&
              saved.Rcx == original + image.entry_rva,
          "preferred-exe-conflict-keeps-original-startup");
}

void hybrid_entry_cases() {
    constexpr uintptr_t mapped = 0x180000000;
    alignas(IMAGE_NT_HEADERS64) BYTE bytes[0x1000]{};
    auto dos = reinterpret_cast<IMAGE_DOS_HEADER *>(bytes);
    dos->e_magic = IMAGE_DOS_SIGNATURE;
    dos->e_lfanew = 0x80;
    auto pe = reinterpret_cast<IMAGE_NT_HEADERS64 *>(bytes + dos->e_lfanew);
    pe->Signature = IMAGE_NT_SIGNATURE;
    pe->FileHeader.Machine = IMAGE_FILE_MACHINE_AMD64;
    pe->OptionalHeader.Magic = IMAGE_NT_OPTIONAL_HDR64_MAGIC;
    pe->OptionalHeader.NumberOfRvaAndSizes = IMAGE_NUMBEROF_DIRECTORY_ENTRIES;
    pe->OptionalHeader.ImageBase = mapped;
    pe->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT] = {0x200, 0x80};
    auto exports = reinterpret_cast<IMAGE_EXPORT_DIRECTORY *>(bytes + 0x200);
    exports->NumberOfNames = exports->NumberOfFunctions = 1;
    exports->AddressOfNames = 0x240;
    exports->AddressOfNameOrdinals = 0x248;
    exports->AddressOfFunctions = 0x250;
    *reinterpret_cast<DWORD *>(bytes + 0x240) = 0x260;
    *reinterpret_cast<DWORD *>(bytes + 0x250) = 0x500;
    memcpy(bytes + 0x260, "Entry", sizeof("Entry"));

    PeView view(bytes, sizeof(bytes));
    check(view.abi() == ImageAbi::x64 && view.entry_rva("Entry", mapped, ImageAbi::x64) == 0x500,
          "plain-x64-entry");

    pe->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_LOAD_CONFIG] =
        {0x280, sizeof(IMAGE_LOAD_CONFIG_DIRECTORY64)};
    auto config = reinterpret_cast<IMAGE_LOAD_CONFIG_DIRECTORY64 *>(bytes + 0x280);
    config->Size = sizeof(*config);
    config->CHPEMetadataPointer = mapped + 0x600;
    DWORD metadata[14]{};
    metadata[0] = 2;
    metadata[1] = 0x640;
    metadata[2] = 2;
    metadata[4] = 0x660;
    metadata[13] = 1;
    memcpy(bytes + 0x600, metadata, sizeof(metadata));
    constexpr DWORD ranges[]{0x502, 0x20, 0x701, 0x20};
    memcpy(bytes + 0x640, ranges, sizeof(ranges));
    constexpr DWORD redirect[]{0x500, 0x700};
    memcpy(bytes + 0x660, redirect, sizeof(redirect));
    check(view.abi() == ImageAbi::arm64ec &&
              view.entry_rva("Entry", mapped, ImageAbi::x64) == 0x500 &&
              view.entry_rva("Entry", mapped, ImageAbi::arm64ec) == 0x700 &&
              view.entry_rva("Entry", mapped, ImageAbi::arm64) == 0,
          "hybrid-entry-uses-validated-native-redirection");
    *reinterpret_cast<DWORD *>(bytes + 0x664) = 0x800;
    check(view.entry_rva("Entry", mapped, ImageAbi::arm64ec) == 0,
          "hybrid-redirection-requires-code-range");
}

void arm64_planner_cases() {
    constexpr uintptr_t target = 0x100000000;
    uint32_t source = 0xd503237f; // PACIBSP.
    HookRequest request{target, target + 0x4000, target + 0x1000,
                        reinterpret_cast<const BYTE *>(&source), sizeof(source), HookInstructionSet::arm64};
    HookPlan plan{};
    auto word = [](const BYTE *bytes) {
        uint32_t value = 0;
        memcpy(&value, bytes, sizeof(value));
        return value;
    };
    check(plan_inline_hook(request, plan) == HookPlanError::none && plan.consumed == 4 &&
              word(plan.patch) == 0x14001000 && word(plan.trampoline) == source &&
              word(plan.trampoline + 4) == 0x17fffc00,
          "arm64-single-instruction-patch");
    source = 0x58000400; // LDR x0, target+0x80.
    check(plan_inline_hook(request, plan) == HookPlanError::none &&
              word(plan.trampoline) == 0x58ff8400,
          "arm64-literal-load-keeps-remote-reference");
    request.trampoline = target + 0x100080 + 4;
    check(plan_inline_hook(request, plan) == HookPlanError::range,
          "arm64-out-of-range-literal-does-not-read-remote-pointer");
}

void planner_cases() {
    hybrid_entry_cases();
    arm64_planner_cases();
    BYTE source[hook_source_bytes]{};
    memset(source, 0x90, sizeof(source));
    const BYTE syscall[] = {0x4c, 0x8b, 0xd1, 0xb8, 1, 0, 0, 0};
    memcpy(source, syscall, sizeof(syscall));
    HookRequest request{0x100000, 0x110000, 0x120000, source, sizeof(source)};
    HookPlan plan{};
    auto result = plan_inline_hook(request, plan);
    check(result == HookPlanError::none && plan.consumed == 8 &&
              !memcmp(plan.trampoline, syscall, sizeof(syscall)),
          "syscall-prefix");
    int32_t offset = 0;
    memcpy(&offset, plan.patch + 1, 4);
    check(plan.patch[0] == 0xe9 && request.target + 5 + offset == request.handler,
          "entry-patch-address");

    const BYTE rip[] = {0x48, 0x8b, 0x05, 0x34, 0x12, 0, 0};
    memcpy(source, rip, sizeof(rip));
    result = plan_inline_hook(request, plan);
    memcpy(&offset, plan.trampoline + 3, 4);
    check(result == HookPlanError::none &&
              request.trampoline + 7 + offset == request.target + 7 + 0x1234,
          "rip-uses-logical-addresses");
    request.trampoline = 0x10000000000ULL;
    check(plan_inline_hook(request, plan) == HookPlanError::range, "rip-out-of-range");
    request.trampoline = 0x120000;
    const BYTE indirect[] = {0xff, 0x25, 0x78, 0x56, 0x34, 0x12};
    memcpy(source, indirect, sizeof(indirect));
    result = plan_inline_hook(request, plan);
    memcpy(&offset, plan.trampoline + 2, 4);
    check(result == HookPlanError::none && plan.consumed == sizeof(indirect) &&
              request.trampoline + 6 + offset == request.target + 6 + 0x12345678,
          "remote-indirect-jump-keeps-pointer-slot");

    const BYTE hinted_branch[] = {0x2e, 0x75, 0x20, 0x90, 0x90};
    memcpy(source, hinted_branch, sizeof(hinted_branch));
    result = plan_inline_hook(request, plan);
    memcpy(&offset, plan.trampoline + 3, 4);
    check(result == HookPlanError::none && plan.trampoline[0] == 0x2e &&
              plan.trampoline[1] == 0x0f && plan.trampoline[2] == 0x85 &&
              request.trampoline + 7 + offset == request.target + 3 + 0x20,
          "prefixed-short-branch-uses-logical-addresses");

    const BYTE far_call[] = {0xe8, 0x20, 0, 0, 0};
    memcpy(source, far_call, sizeof(far_call));
    request.trampoline = 0x10000000000ULL;
    result = plan_inline_hook(request, plan);
    uintptr_t address = 0;
    memcpy(&offset, plan.trampoline + 2, sizeof(offset));
    if (offset >= 0 && static_cast<size_t>(offset) <= hook_trampoline_bytes - 6 - sizeof(address))
        memcpy(&address, plan.trampoline + 6 + offset, sizeof(address));
    check(result == HookPlanError::none && plan.trampoline[0] == 0xff &&
              plan.trampoline[1] == 0x15 && address == request.target + 5 + 0x20,
          "remote-call-outside-rel32-uses-absolute-target");
    request.trampoline = 0x120000;
    request.handler = 0x10000000000ULL;
    check(plan_inline_hook(request, plan) == HookPlanError::range, "entry-out-of-range");
    request.handler = 0x110000;

    const BYTE forward[] = {0x75, 2, 0x90, 0x90, 0x90};
    memcpy(source, forward, sizeof(forward));
    check(plan_inline_hook(request, plan) == HookPlanError::none, "internal-forward-branch");
    const BYTE middle[] = {0x75, 1, 0x48, 0x31, 0xc0};
    memcpy(source, middle, sizeof(middle));
    check(plan_inline_hook(request, plan) == HookPlanError::branch, "branch-into-instruction");
    const BYTE backward[] = {0x75, 0x20, 0xeb, 0xfc, 0x90};
    memcpy(source, backward, sizeof(backward));
    result = plan_inline_hook(request, plan);
    memcpy(&offset, plan.trampoline + 7, sizeof(offset));
    check(result == HookPlanError::none && plan.trampoline[6] == 0xe9 && offset == -11,
          "branch-back-over-expansion");
    const BYTE loop[] = {0xe2, 0x20, 0x90, 0x90, 0x90};
    memcpy(source, loop, sizeof(loop));
    check(plan_inline_hook(request, plan) == HookPlanError::branch, "external-loop-rejected");
    const BYTE internal_call[] = {0xe8, 0xfb, 0xff, 0xff, 0xff};
    memcpy(source, internal_call, sizeof(internal_call));
    check(plan_inline_hook(request, plan) == HookPlanError::branch, "call-into-patch-rejected");
    const BYTE vector[] = {0xc5, 0xf8, 0x77, 0x90, 0x90};
    memcpy(source, vector, sizeof(vector));
    check(plan_inline_hook(request, plan) == HookPlanError::instruction, "unsupported-vex");
    const BYTE xbegin[] = {0xc7, 0xf8, 0, 0, 0, 0};
    memcpy(source, xbegin, sizeof(xbegin));
    check(plan_inline_hook(request, plan) == HookPlanError::instruction, "unsupported-xbegin");
    source[0] = 0xcc;
    check(plan_inline_hook(request, plan) == HookPlanError::instruction,
          "breakpoint-entry-rejected");
    memset(source, 0x66, sizeof(source));
    check(plan_inline_hook(request, plan) == HookPlanError::instruction, "overlong-prefixes");
    memset(source, 0x90, sizeof(source));
    source[0] = 0x48;
    source[1] = 0xb8;
    request.source_size = 5;
    check(plan_inline_hook(request, plan) == HookPlanError::instruction, "truncated-instruction");

    auto pages =
        static_cast<BYTE *>(VirtualAlloc(nullptr, 8192, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE));
    DWORD previous = 0;
    memset(pages + 4091, 0x90, 5);
    VirtualProtect(pages + 4096, 4096, PAGE_NOACCESS, &previous);
    request.source = pages + 4091;
    check(plan_inline_hook(request, plan) == HookPlanError::none, "bounded-page-end-input");
    VirtualFree(pages, 0, MEM_RELEASE);
}

using Function = int (*)();
Function predecessor = nullptr;
int visits = 0;
int handler() {
    ++visits;
    return predecessor() + 1;
}
void chained_entries() {
    const char *names[] = {"chain-e9", "chain-eb", "chain-ff25", "chain-mov-jmp",
                           "endbr-entry", "chain-eb-multi-nop"};
    for (int shape = 0; shape < 6; ++shape) {
        auto page = static_cast<BYTE *>(
            VirtualAlloc(nullptr, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_EXECUTE_READWRITE));
        memset(page, 0x90, 4096);
        BYTE *prior = page + 128, *trampoline = page + 256, *bridge = page + 512;
        const BYTE old_handler[] = {0xb8, 41, 0, 0, 0, 0xc3};
        memcpy(prior, old_handler, sizeof(old_handler));
        if (shape == 0) {
            page[0] = 0xe9;
            int32_t offset = 123;
            memcpy(page + 1, &offset, 4);
        } else if (shape == 1 || shape == 5) {
            page[0] = 0xeb;
            page[1] = 126;
            if (shape == 5) {
                const BYTE nop[] = {0x0f, 0x1f, 0x00};
                memcpy(page + 2, nop, sizeof(nop));
            }
        } else if (shape == 2) {
            const BYTE jump[] = {0xff, 0x25, 26, 0, 0, 0};
            memcpy(page, jump, sizeof(jump));
            memcpy(page + 32, &prior, 8);
        } else if (shape == 3) {
            page[0] = 0x48;
            page[1] = 0xb8;
            memcpy(page + 2, &prior, 8);
            page[10] = 0xff;
            page[11] = 0xe0;
        } else {
            const BYTE endbr[] = {0xf3, 0x0f, 0x1e, 0xfa};
            memcpy(page, endbr, sizeof(endbr));
            memcpy(page + 4, old_handler, sizeof(old_handler));
        }
        // An in-page bridge keeps the public entry's rel32 range independent
        // of where the test EXE and its C++ handler happen to be loaded.
        const BYTE indirect[] = {0xff, 0x25, 0, 0, 0, 0};
        memcpy(bridge, indirect, sizeof(indirect));
        auto destination = &handler;
        memcpy(bridge + 6, &destination, 8);
        HookRequest request{reinterpret_cast<uintptr_t>(page), reinterpret_cast<uintptr_t>(bridge),
                            reinterpret_cast<uintptr_t>(trampoline), page, hook_source_bytes};
        HookPlan plan{};
        bool pass = plan_inline_hook(request, plan) == HookPlanError::none;
        if (pass) {
            memcpy(trampoline, plan.trampoline, sizeof(plan.trampoline));
            predecessor = reinterpret_cast<Function>(trampoline);
            pass = predecessor() == 41;
            memcpy(page, plan.patch, sizeof(plan.patch));
            FlushInstructionCache(GetCurrentProcess(), page, 4096);
            visits = 0;
            pass = pass && reinterpret_cast<Function>(page)() == 42 && visits == 1;
            if (shape == 2) {
                BYTE *second = page + 160;
                const BYTE second_handler[] = {0xb8, 50, 0, 0, 0, 0xc3};
                memcpy(second, second_handler, sizeof(second_handler));
                memcpy(page + 32, &second, sizeof(second));
                FlushInstructionCache(GetCurrentProcess(), second, sizeof(second_handler));
                pass = pass && reinterpret_cast<Function>(page)() == 51 && visits == 2;
            }
        }
        check(pass, names[shape]);
        VirtualFree(page, 0, MEM_RELEASE);
    }
}

using ArgumentFunction = int (*)(int);
ArgumentFunction argument_predecessor = nullptr;
int argument_handler(int value) { return argument_predecessor(value) + 1; }

void relocated_operations() {
    const char *names[] = {"execute-rip-load", "execute-relative-call", "execute-conditional-branch",
                           "execute-internal-backward-branch"};
    for (int operation = 0; operation < 4; ++operation) {
        auto page = static_cast<BYTE *>(
            VirtualAlloc(nullptr, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_EXECUTE_READWRITE));
        memset(page, 0x90, 4096);
        const BYTE value[] = {0xb8, 41, 0, 0, 0, 0xc3};
        memcpy(page + 128, value, sizeof(value));
        if (operation == 0) {
            const BYTE load[] = {0x8b, 0x05, 122, 0, 0, 0, 0xc3};
            memcpy(page, load, sizeof(load));
            DWORD data = 41;
            memcpy(page + 128, &data, sizeof(data));
        } else if (operation == 1) {
            const BYTE call[] = {0xe8, 123, 0, 0, 0, 0xc3};
            memcpy(page, call, sizeof(call));
        } else if (operation == 2) {
            const BYTE conditional[] = {0x85, 0xc9, 0x74, 124, 0x90, 0xb8, 40, 0, 0, 0, 0xc3};
            memcpy(page, conditional, sizeof(conditional));
        } else {
            // dec ecx; jnz to the relocated dec; nop; return 41.
            const BYTE loop[] = {0xff, 0xc9, 0x75, 0xfc, 0x90, 0xb8, 41, 0, 0, 0, 0xc3};
            memcpy(page, loop, sizeof(loop));
        }
        const BYTE jump[] = {0xff, 0x25, 0, 0, 0, 0};
        memcpy(page + 512, jump, sizeof(jump));
        const auto handler_address = operation >= 2 ? reinterpret_cast<uintptr_t>(&argument_handler)
                                                     : reinterpret_cast<uintptr_t>(&handler);
        memcpy(page + 518, &handler_address, sizeof(handler_address));
        HookRequest request{reinterpret_cast<uintptr_t>(page),
                            reinterpret_cast<uintptr_t>(page + 512),
                            reinterpret_cast<uintptr_t>(page + 256), page, hook_source_bytes};
        HookPlan plan{};
        bool pass = plan_inline_hook(request, plan) == HookPlanError::none;
        if (pass) {
            memcpy(page + 256, plan.trampoline, sizeof(plan.trampoline));
            memcpy(page, plan.patch, sizeof(plan.patch));
            FlushInstructionCache(GetCurrentProcess(), page, 4096);
            if (operation >= 2) {
                argument_predecessor = reinterpret_cast<ArgumentFunction>(page + 256);
                auto entry = reinterpret_cast<ArgumentFunction>(page);
                pass = operation == 2
                           ? entry(0) == 42 && entry(1) == 41 && argument_predecessor(0) == 41 &&
                                 argument_predecessor(1) == 40
                           : entry(2) == 42 && argument_predecessor(3) == 41;
            } else {
                predecessor = reinterpret_cast<Function>(page + 256);
                pass = reinterpret_cast<Function>(page)() == 42 && predecessor() == 41;
            }
        }
        check(pass, names[operation]);
        VirtualFree(page, 0, MEM_RELEASE);
    }
}

void installer(bool relay) {
    auto api = native_api();
    auto state = std::make_unique<AgentState>();
    auto pages =
        static_cast<BYTE *>(VirtualAlloc(nullptr, 8192, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE));
    memset(pages, 0x90, 8192);
    const BYTE original[] = {0xb8, 41, 0, 0, 0, 0xc3};
    const BYTE replacement[] = {0xb8, 42, 0, 0, 0, 0xc3};
    state->native_relay = relay;
    const auto installed = selected_hooks(relay ? 0 : state->modules(), true);
    for (size_t i = 0; i < hook_count; ++i) {
        auto target = pages + i * 32, destination = pages + 1024 + i * 32;
        memcpy(target, original, sizeof(original));
        memcpy(destination, replacement, sizeof(replacement));
        state->hooks[i] = {reinterpret_cast<uintptr_t>(target),
                           installed & (1u << i) ? reinterpret_cast<uintptr_t>(destination) : 0,
                           reinterpret_cast<uintptr_t>(pages + 4096 + i * hook_trampoline_bytes)};
    }
    DWORD previous = 0;
    VirtualProtect(pages, 4096, PAGE_EXECUTE_READ, &previous);
    auto status = install_hooks(api, current_process(), *state, installed);
    bool pass = status >= 0 && installed == (relay ? bit(HookId::create_process) : (bit(HookId::allocate) - 1));
    VirtualProtect(pages + 4096, 4096, PAGE_EXECUTE_READ, &previous);
    FlushInstructionCache(GetCurrentProcess(), pages, 8192);
    for (size_t i = 0; i < hook_count; ++i) {
        const bool patched = (installed & (1u << i)) != 0;
        pass = pass && reinterpret_cast<Function>(state->hooks[i].target)() == (patched ? 42 : 41);
        const auto thunk = state->hooks[i].trampoline;
        pass = pass && (patched ? reinterpret_cast<Function>(thunk)() == 41
                                : *reinterpret_cast<const BYTE *>(thunk) == 0x90);
    }
    auto originals = bind_original_calls(*state, installed);
    visit_hooks(originals, [&](HookId id, const char *, auto entry) {
        const auto &slot = state->hooks[static_cast<size_t>(id)];
        pass = pass && reinterpret_cast<uintptr_t>(entry) ==
                           (installed & bit(id) ? slot.trampoline : slot.target);
    });
    MEMORY_BASIC_INFORMATION info{};
    VirtualQuery(pages, &info, sizeof(info));
    pass = pass && info.Protect == PAGE_EXECUTE_READ;
    check(pass, relay ? "installer-relay-scope-and-protection" : "installer-all-and-protection");
    VirtualFree(pages, 0, MEM_RELEASE);
}
} // namespace

int wmain(int argc, wchar_t **argv) {
    if (argc != 3)
        return 2;
    creation_attributes();
    agent_window();
    install_at_a_different_address(argv[1], argv[2]);
    module_defaults();
    serial_parameters();
    preferred_exe_conflict();
    planner_cases();
    chained_entries();
    relocated_operations();
    installer(false);
    installer(true);
    return failures ? 1 : 0;
}
