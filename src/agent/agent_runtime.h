#pragma once

#include "msys_sandbox_compat/agent.h"

extern "C" __declspec(dllexport) msys_sandbox_compat::AgentState g_agent_state;
extern "C" __declspec(dllexport) BYTE g_agent_thunks[msys_sandbox_compat::hook_count]
                                                    [msys_sandbox_compat::hook_trampoline_bytes];
void register_unwind();
NTSTATUS install_runtime_hooks(msys_sandbox_compat::AgentState &state, uint32_t installed);

// Diagnostic worktree only.
bool release_diagnostic_reservation(msys_sandbox_compat::AgentState &state, PVOID volatile &reservation,
                                    volatile LONG &releasing, const char *match_event = nullptr);
bool release_diagnostic_heap(msys_sandbox_compat::AgentState &state, const char *match_event);
bool trace_cygheap_window(msys_sandbox_compat::AgentState &state, const char *phase,
                          bool log_free = false, const char *free_phase = nullptr);

struct LegacyPerlMapTrace;
void reserve_diagnostic_placeholders(msys_sandbox_compat::AgentState &state);
bool replace_diagnostic_placeholder(msys_sandbox_compat::AgentState &state,
                                    msys_sandbox_compat::DiagnosticAddressRange request,
                                    HANDLE process, PVOID *base, PSIZE_T size,
                                    ULONG type, ULONG protection, NTSTATUS &status);
enum class PlaceholderHandoffStep { split_and_release, prepare, release_prepared };
bool handoff_diagnostic_placeholders(msys_sandbox_compat::AgentState &state,
                                     msys_sandbox_compat::DiagnosticAddressRange request,
                                     PlaceholderHandoffStep step, LegacyPerlMapTrace *trace);
void observe_startup_faults(msys_sandbox_compat::AgentState &state);
