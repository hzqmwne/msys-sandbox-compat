#pragma once

#include "identify.h"
#include "inline_hook.h"
#include "native_buffer.h"
#include <limits.h>
#include <type_traits>

namespace msys_sandbox_compat {

constexpr size_t object_root_chars = 512;
constexpr uint32_t agent_abi = 20;

enum class Module : uint32_t {
    heap_window = 1u << 1,
    exe_placement = 1u << 2,
    dll_placement = 1u << 3,
    named_objects = 1u << 4,
    process_dacl = 1u << 5,
    token_dacl = 1u << 6,
    serial_loader = 1u << 7,
    loader_heap = 1u << 8
};

constexpr uint32_t bit(Module module) { return static_cast<uint32_t>(module); }
constexpr uint32_t runtime_modules = bit(Module::heap_window) |
                                     bit(Module::exe_placement) | bit(Module::dll_placement) |
                                     bit(Module::named_objects) | bit(Module::process_dacl) |
                                     bit(Module::token_dacl);
constexpr uint32_t acl_modules = bit(Module::named_objects) | bit(Module::process_dacl) | bit(Module::token_dacl);

constexpr uint32_t local_modules = acl_modules | bit(Module::exe_placement) |
                                   bit(Module::dll_placement) | bit(Module::loader_heap);
constexpr uint32_t creation_modules = bit(Module::heap_window) | bit(Module::process_dacl);
constexpr uint32_t arm_host_modules = bit(Module::serial_loader) | bit(Module::loader_heap);

struct ModulePolicy {
    uint32_t on{};
    uint32_t off{};
    uint32_t automatic = runtime_modules;

    uint32_t enabled() const { return (automatic | on) & ~off; }
};

// Creation also protects preferred EXE addresses from initial stack placement.
// Loader placeholders begin above the EXE range after image placement.
constexpr uintptr_t creation_window_base = 0x100000000ULL;
constexpr uintptr_t loader_window_base = 0x200000000ULL;
constexpr uintptr_t msys_window_end = 0x1000000000ULL;

struct AgentState;
NTSTATUS create_with_policy(
    AgentState &state, CreateUserProcess create, PHANDLE process, PHANDLE thread,
    ACCESS_MASK process_access, ACCESS_MASK thread_access, POBJECT_ATTRIBUTES process_attributes,
    POBJECT_ATTRIBUTES thread_attributes, ULONG process_flags, ULONG thread_flags,
    PRTL_USER_PROCESS_PARAMETERS parameters, void *create_info, void *attributes, bool &reserved);

enum class HookId : size_t {
    directory,
    section,
    mutant,
    symbolic_link,
    named_pipe,
    map_view,
    map_view_ex,
    create_process,
    set_token,
    set_security,
    event,
    pipe_open,
    pipe_connect,
    allocate,
    allocate_ex,
    startup,
    count
};
constexpr size_t hook_count = static_cast<size_t>(HookId::count);
constexpr uint32_t bit(HookId hook) { return 1u << static_cast<size_t>(hook); }

template <typename Visit> void visit_hooks(NativeApi &api, Visit visit) {
    visit(HookId::directory, "hook_directory", api.create_directory);
    visit(HookId::section, "hook_section", api.create_section);
    visit(HookId::mutant, "hook_mutant", api.create_mutant);
    visit(HookId::symbolic_link, "hook_link", api.create_link);
    visit(HookId::named_pipe, "hook_pipe", api.create_pipe);
    visit(HookId::map_view, "hook_map", api.map_section);
    visit(HookId::map_view_ex, "hook_map_ex", api.map_section_ex);
    visit(HookId::create_process, "hook_process", api.create_process);
    visit(HookId::set_token, "hook_set_token", api.set_token);
    visit(HookId::set_security, "hook_set_security", api.set_security);
    visit(HookId::event, "hook_event", api.create_event);
    visit(HookId::pipe_open, "hook_open_pipe", api.open_file);
    visit(HookId::pipe_connect, "hook_connect_pipe", api.create_file);
    visit(HookId::allocate, "hook_allocate", api.allocate);
    visit(HookId::allocate_ex, "hook_allocate_ex", api.allocate_ex);
}

struct HookSlot {
    uintptr_t target;
    uintptr_t handler;
    uintptr_t trampoline;
    HookInstructionSet instructions = HookInstructionSet::x64;
};

// ARM64EC agents enter before the system's indirect-call dispatcher is ready.
// The installer fills this read-only section with validated native targets
// for the agent's own indirect calls.
struct AgentNativeCalls {
    static constexpr size_t api_count = sizeof(NativeApi) / sizeof(uintptr_t);
    uintptr_t trampolines;
    uintptr_t trampoline_end;
    size_t count;
    uintptr_t entries[api_count + 1];
};
static_assert(sizeof(NativeApi) % sizeof(uintptr_t) == 0);
static_assert(offsetof(AgentNativeCalls, count) == 16 && offsetof(AgentNativeCalls, entries) == 24);
static_assert(hook_trampoline_bytes == 64);

struct ParentStartData {
    uintptr_t image_base;
    size_t path_chars;
    wchar_t image_path[image_path_chars];
};

struct LoaderHeapNode;
struct LoaderHeap {
    LoaderHeapNode *root;
    LoaderHeapNode *free_nodes;
    size_t available;
    ULONG_PTR pid;
    volatile LONG lock;
    bool active;
};

struct ProcessState {
    volatile LONG unwind_state;
    RuntimeKind runtime;
    uint32_t modules;
    BYTE loader_entry[hook_patch_bytes];
    PVOID volatile object_security;
    ParentStartData image;
    LoaderHeap loader_heap;
};

struct AgentPayload {
    const BYTE *bytes;
    size_t size;
};
constexpr size_t agent_payload_count = 3;
using AgentPayloads = AgentPayload[agent_payload_count];

struct AgentState {
    uint32_t trace;
    uint32_t native_relay;
    uint32_t propagate;
    uintptr_t self_base;
    uint32_t self_size;
    uintptr_t ntdll_base;
    NativeApi api;
    AgentPayloads payloads;
    wchar_t object_root[object_root_chars];
    uint32_t root_chars;
    HookSlot hooks[hook_count];
    // Each process begins with fresh local state.
    ProcessState local;
    ParentStartData parent;
    ModulePolicy module_policy;
    HANDLE trace_file;

    uint32_t modules() const { return module_policy.enabled(); }
    bool enabled(Module module) const { return (modules() & bit(module)) != 0; }
    uint32_t local_policy(RuntimeKind runtime) const {
        const auto selected = runtime == RuntimeKind::native ? module_policy.on : modules();
        return selected & local_modules & ~module_policy.off;
    }
    uint32_t creation_policy() const {
#if defined(_M_ARM64EC)
        constexpr auto serial = bit(Module::serial_loader);
#else
        const auto serial = module_policy.on & bit(Module::serial_loader);
#endif
        return modules() & (creation_modules | serial);
    }
    bool prepares_process() const {
        return propagate || (modules() & local_modules);
    }
};

static_assert(sizeof(void *) == 8, "The agent requires a 64-bit target");
static_assert(hook_count > 0 && hook_count <= sizeof(uint32_t) * CHAR_BIT);
static_assert(std::is_trivially_copyable_v<AgentState> && std::is_standard_layout_v<AgentState>);
static_assert(std::is_trivially_copyable_v<ParentStartData> &&
              std::is_standard_layout_v<ParentStartData>);

PRTL_USER_PROCESS_PARAMETERS serial_loader_parameters(const AgentState &state, NativeBuffer &copy,
                                                      PRTL_USER_PROCESS_PARAMETERS input);
NTSTATUS protect_agent(const NativeApi &api, HANDLE process, const void *image, AgentState &state);
uint32_t selected_hooks(uint32_t modules, bool propagate = false, bool map_ex = true);
NativeApi bind_original_calls(const AgentState &state, uint32_t installed);
NTSTATUS install_hooks(const NativeApi &api, HANDLE process, const AgentState &state,
                        uint32_t installed, BYTE *loader_entry = nullptr);
NTSTATUS replace_entry(const NativeApi &api, HANDLE process, void *entry, const BYTE *code,
                       SIZE_T patch_size);
void capture_parent_image(const NativeApi &api, uintptr_t base, ParentStartData &image);
void prepare_exe_layout(AgentState &state, BYTE *peb, uintptr_t *saved_entry, uintptr_t &base,
                        const ImageRecord &image);
NTSTATUS release_heap_reservation(const NativeApi &api, HANDLE process, const AgentState &state);
void agent_log(const AgentState &state, const char *event, ULONG_PTR number = 0);

} // namespace msys_sandbox_compat
