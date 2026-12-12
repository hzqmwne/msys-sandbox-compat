#pragma once

#include "agent_runtime.h"

constexpr uintptr_t legacy_perl_base = 0x380000000ULL;
constexpr size_t legacy_perl_image_size = 0x3ab000;
constexpr ULONG legacy_perl_file_size = 0x3a1067;

struct LegacyPerlMapTrace {
    struct Vad {
        static constexpr unsigned capacity = 4;
        LARGE_INTEGER time;
        unsigned count;
        NTSTATUS status;
        MEMORY_BASIC_INFORMATION regions[capacity];
    };
    struct Handoff {
        LARGE_INTEGER time;
        msys_sandbox_compat::DiagnosticAddressRange owner;
        msys_sandbox_compat::DiagnosticAddressRange cut;
        const char *operation;
        NTSTATUS status;
    };
    struct Attempt {
        uintptr_t address;
        SIZE_T size;
        LONGLONG offset;
        NTSTATUS address_read;
        NTSTATUS size_read;
        NTSTATUS offset_read;
    };

    HANDLE section, process;
    const void *caller, *base_pointer, *size_pointer, *offset_pointer;
    ULONG_PTR zero;
    SIZE_T commit;
    ULONG inherit, allocation, protection, extended_count;
    bool forced, extended;
    Attempt input, fixed_output, retry_input, retry_output;
    NTSTATUS fixed_status, retry_status, restore_status;
    bool retried, image_ready_before_return;
    LARGE_INTEGER fixed_enter, fixed_return, retry_enter, retry_return;
    LARGE_INTEGER exclusive_wait, exclusive_acquired;
    Vad before, after_handoff, after_failure;
    uintptr_t occupant_end, stack_tid, stack_teb, stack_base, stack_limit, stack_start;
    LONGLONG stack_created;
    NTSTATUS stack_enum_status, stack_start_status, stack_times_status;
    static constexpr unsigned handoff_capacity = 6;
    Handoff handoff[handoff_capacity];
    unsigned handoff_count;
#ifdef MSYS_SANDBOX_COMPAT_LOADER_CENSUS
    ULONG threads_before, threads_after;
#endif
};

#ifdef MSYS_SANDBOX_COMPAT_LOADER_CENSUS
ULONG count_loader_threads(const msys_sandbox_compat::NativeApi &api);
ULONG *loader_threads_parameter();
#endif

void report_exe_occupancy(const msys_sandbox_compat::AgentState &state, HANDLE process,
                          uintptr_t image_base, const char *phase);
LARGE_INTEGER legacy_map_time(const msys_sandbox_compat::NativeApi &api);
void legacy_map_vad(const msys_sandbox_compat::NativeApi &api, LegacyPerlMapTrace::Vad &vad);
void legacy_map_args(const msys_sandbox_compat::NativeApi &api, LegacyPerlMapTrace::Attempt &args,
                     PVOID *base, PSIZE_T size, PLARGE_INTEGER offset);
void report_legacy_perl_map(const msys_sandbox_compat::AgentState &state, const LegacyPerlMapTrace &trace);
void report_xtajit_create(msys_sandbox_compat::AgentState &state, const void *caller, const void *entry);
void report_low_fixed_map(const msys_sandbox_compat::AgentState &state, uintptr_t requested,
                          const PVOID *result, NTSTATUS status);
#ifdef MSYS_SANDBOX_COMPAT_GUARD_PLACEHOLDER_HANDOFF
void report_handoff_wait(const msys_sandbox_compat::AgentState &state, const char *site,
                         const void *caller, bool writer,
                         const msys_sandbox_compat::PlaceholderAddressGate &snapshot,
                         uintptr_t allocation_base, SIZE_T allocation_size, ULONG allocation_type);
#endif
#if defined(MSYS_SANDBOX_COMPAT_TRACE_LEGACY_PERL_WORKERS) && defined(MSYS_SANDBOX_COMPAT_GUARD_PLACEHOLDER_HANDOFF)
void report_handoff_lock(const msys_sandbox_compat::AgentState &state, const char *site,
                         const char *event, const void *caller, uintptr_t handoff);
#endif
