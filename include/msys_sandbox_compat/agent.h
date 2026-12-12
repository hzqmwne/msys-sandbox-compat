#pragma once

#include "identify.h"
#include "inline_hook.h"
#include "native_buffer.h"
#include <limits.h>
#include <type_traits>

namespace msys_sandbox_compat {

constexpr size_t object_root_chars = 512;
#ifdef MSYS_SANDBOX_COMPAT_GUARD_PLACEHOLDER_HANDOFF
// Guarded agents have extra hook slots and process-local state.
constexpr uint32_t agent_abi = 32;
#else
constexpr uint32_t agent_abi = 24;
#endif

enum class DiagnosticHeapHandoff : uint32_t {
    early, open_file, map_view, dll_entry, fixed_alloc, split_heap, three_windows, placeholder, whole_window
};
constexpr uintptr_t diagnostic_heap_base = 0x800000000ULL;
constexpr SIZE_T diagnostic_heap_extent = 0x800000000ULL;

struct DiagnosticAddressRange {
    uintptr_t begin;
    uintptr_t end;
};
constexpr DiagnosticAddressRange diagnostic_address_ranges[] = {
    {0x200000000ULL, 0x800000000ULL},
    {0x800000000ULL, 0xa00000000ULL},
    {0xa00000000ULL, 0x1000000000ULL},
};
constexpr size_t diagnostic_address_range_count = sizeof(diagnostic_address_ranges) / sizeof(DiagnosticAddressRange);

inline bool diagnostic_split_windows(DiagnosticHeapHandoff mode) {
    return mode == DiagnosticHeapHandoff::split_heap || mode == DiagnosticHeapHandoff::three_windows;
}

enum class Module : uint32_t {
    propagation = 1u << 0,
    heap_window = 1u << 1,
    exe_placement = 1u << 2,
    dll_placement = 1u << 3,
    ipc = 1u << 4,
    process_dacl = 1u << 5,
    token_dacl = 1u << 6
};

constexpr uint32_t bit(Module module) { return static_cast<uint32_t>(module); }
constexpr uint32_t runtime_modules = bit(Module::propagation) | bit(Module::heap_window) |
                                     bit(Module::exe_placement) | bit(Module::dll_placement) |
                                     bit(Module::ipc) | bit(Module::process_dacl) |
                                     bit(Module::token_dacl);
constexpr uint32_t acl_modules = bit(Module::ipc) | bit(Module::process_dacl) | bit(Module::token_dacl);

// Both AMD64 runtimes place stacks, cygheap and userheap below mmap.
// Keep that address window clear only through kernel process creation.
constexpr uintptr_t msys_heap_base = 0x200000000ULL;
constexpr size_t msys_heap_extent = 0x1000000000ULL - msys_heap_base;

class HeapReservation {
  public:
    HeapReservation(const NativeApi &api, void *attributes, DiagnosticAddressRange image = {});
    void *attributes() const { return attributes_; }

  private:
    HeapReservation(const NativeApi &api, void *attributes, SIZE_T bytes, DiagnosticAddressRange image);
    NativeBuffer storage_;
    void *attributes_;
};

enum class HookId : size_t {
    directory,
    section,
    mutant,
    symbolic_link,
    named_pipe,
    map_view,
    create_process,
    set_token,
    set_security,
    event,
    pipe_open,
    pipe_connect,
    startup,
    allocate_memory,
    allocate_memory_ex,
    create_thread_ex,
    map_view_ex,
#ifdef MSYS_SANDBOX_COMPAT_GUARD_PLACEHOLDER_HANDOFF
    release_worker_factory_worker,
#endif
#ifdef MSYS_SANDBOX_COMPAT_TRACE_LEGACY_PERL_WORKERS
    create_worker_factory,
    set_worker_factory,
    wait_worker_factory,
#endif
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
#ifdef MSYS_SANDBOX_COMPAT_GUARD_PLACEHOLDER_HANDOFF
    visit(HookId::release_worker_factory_worker, "hook_release_worker_factory_worker",
          api.release_worker_factory_worker);
#endif
    visit(HookId::allocate_memory, "hook_trace_allocate", api.allocate);
    visit(HookId::allocate_memory_ex, "hook_trace_allocate_ex", api.allocate_ex);
    visit(HookId::create_thread_ex, "hook_trace_create_thread", api.create_thread_ex);
#ifdef MSYS_SANDBOX_COMPAT_TRACE_LEGACY_PERL_WORKERS
    visit(HookId::create_worker_factory, "hook_legacy_create_factory", api.create_worker_factory);
    visit(HookId::set_worker_factory, "hook_legacy_set_factory", api.set_worker_factory);
    visit(HookId::wait_worker_factory, "hook_legacy_wait_factory", api.wait_worker_factory);
#endif
    visit(HookId::create_process, "hook_process", api.create_process);
    visit(HookId::set_token, "hook_set_token", api.set_token);
    visit(HookId::set_security, "hook_set_security", api.set_security);
    visit(HookId::event, "hook_event", api.create_event);
    visit(HookId::pipe_open, "hook_open_pipe", api.open_file);
    visit(HookId::pipe_connect, "hook_connect_pipe", api.create_file);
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
    wchar_t image_path[image_path_chars];
};

struct DiagnosticDllEntry {
    PVOID address;
    BYTE patch[hook_patch_bytes];
};

struct DiagnosticHeapReservation {
    PVOID volatile base;
    volatile LONG releasing;
    volatile LONG detour_status;
    volatile LONG detour_completed;
};
static_assert(offsetof(DiagnosticHeapReservation, releasing) == 8);
static_assert(offsetof(DiagnosticHeapReservation, detour_status) == 12);
static_assert(offsetof(DiagnosticHeapReservation, detour_completed) == 16);

struct DiagnosticReservation {
    PVOID volatile base;
    volatile LONG releasing;
};

constexpr size_t diagnostic_placeholder_capacity = 128;

#ifdef MSYS_SANDBOX_COMPAT_GUARD_PLACEHOLDER_HANDOFF
struct PlaceholderAddressOwner {
    PlaceholderAddressOwner *next;
    ULONG_PTR thread;
    bool exclusive;
    uintptr_t handoff;
};

struct PlaceholderAddressOwners {
    volatile LONG lock;
    PlaceholderAddressOwner *head;
};

constexpr size_t placeholder_address_owner_buckets = 16;

struct PlaceholderAddressGate {
    volatile LONG lock;
    volatile LONG sequence;
    unsigned readers;
    unsigned waiters;
    ULONGLONG generation;
    ULONG_PTR writer_thread;
    bool writer;
    bool released;
    bool range_occupied;
    ULONG expected_type;
    volatile LONG release_syscall;
    volatile LONG bounded_hole;
    const char *writer_site;
    const void *writer_caller;
    DiagnosticAddressRange range;
};
#endif

struct DiagnosticPlaceholderState {
    volatile LONG active;
#ifdef MSYS_SANDBOX_COMPAT_GUARD_PLACEHOLDER_HANDOFF
    PlaceholderAddressGate address_gate;
    PlaceholderAddressOwners address_owners[placeholder_address_owner_buckets];
#endif
    volatile LONG lock;
    size_t count;
    DiagnosticAddressRange ranges[diagnostic_placeholder_capacity];
#ifdef MSYS_SANDBOX_COMPAT_TRACE_LEGACY_PERL_MAP
    NTSTATUS legacy_full_reservation_status;
    DiagnosticAddressRange legacy_initial_owner;
#endif
};

struct ProcessState {
#ifdef MSYS_SANDBOX_COMPAT_TRACE_LEGACY_PERL_WORKERS
    volatile LONG legacy_worker_tids[24];
#endif
    DiagnosticPlaceholderState diagnostic_placeholders;
    volatile LONG unwind_state;
    volatile LONG diagnostic_observed;
    volatile LONG startup_observer_installing;
    volatile LONG startup_fault_count;
    DiagnosticHeapReservation diagnostic_heap;
    DiagnosticReservation diagnostic_windows[diagnostic_address_range_count];
    volatile LONG diagnostic_entry_installing;
    DiagnosticDllEntry diagnostic_entries[8];
    RuntimeKind runtime;
    BYTE loader_entry[hook_patch_bytes];
    PVOID volatile object_security;
    ParentStartData image;
#ifdef MSYS_SANDBOX_COMPAT_GUARD_PLACEHOLDER_HANDOFF
    DiagnosticAddressRange relocated_exe;
    volatile LONG exe_reservation_reported;
#endif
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
    DiagnosticHeapHandoff diagnostic_heap_handoff;
    uintptr_t diagnostic_x64_free;
    uintptr_t self_base;
    uint32_t self_size;
    uintptr_t ntdll_base;
    NativeApi api;
    AgentPayloads payloads;
    wchar_t object_root[object_root_chars];
    uint32_t root_chars;
    HookSlot hooks[hook_count];
    // Process-local fields are reset when cloning into a new suspended child.
    ProcessState local;
    ParentStartData parent;
    uint32_t disabled_modules;
    HANDLE trace_file;

    uint32_t modules() const { return runtime_modules & ~disabled_modules; }
    bool enabled(Module module) const { return (modules() & bit(module)) != 0; }
    uint32_t modules_for_image(RuntimeKind runtime) const {
        return runtime != RuntimeKind::native ? modules()
                                             : native_relay ? bit(Module::propagation) : 0;
    }
};

static_assert(sizeof(void *) == 8, "The agent requires a 64-bit target");
static_assert(hook_count > 0 && hook_count <= sizeof(uint32_t) * CHAR_BIT);
static_assert(std::is_trivially_copyable_v<AgentState> && std::is_standard_layout_v<AgentState>);
static_assert(std::is_trivially_copyable_v<ParentStartData> &&
              std::is_standard_layout_v<ParentStartData>);

NTSTATUS protect_agent(const NativeApi &api, HANDLE process, const void *image, AgentState &state);
uint32_t selected_hooks(uint32_t modules);
NativeApi bind_original_calls(const AgentState &state, uint32_t installed);
NTSTATUS install_hooks(const NativeApi &api, HANDLE process, const AgentState &state,
                        uint32_t installed, BYTE *loader_entry = nullptr);
NTSTATUS replace_entry(const NativeApi &api, HANDLE process, void *entry, const BYTE *code,
                       SIZE_T patch_size);
NTSTATUS stage_startup(const NativeApi &api, HANDLE process, const AgentState &state,
                        AgentState *remote, const ParentStartData &parent);
void capture_parent_image(const NativeApi &api, uintptr_t base, ParentStartData &image);
NTSTATUS prepare_exe_layout(AgentState &state, BYTE *peb, uintptr_t *saved_entry, uintptr_t &base,
                            const ImageRecord &image);
bool is_runtime_fork(const NativeApi &api, const void *process_parameters);
NTSTATUS release_heap_reservation(const NativeApi &api, HANDLE process, const AgentState &state,
                                  DiagnosticAddressRange image = {});
NTSTATUS clone_agent(HANDLE process, AgentState &source);
void agent_log(const AgentState &state, const char *event, ULONG_PTR number = 0);
void agent_log(const AgentState &state, const char *event, ULONG_PTR number, bool diagnostic);

} // namespace msys_sandbox_compat
