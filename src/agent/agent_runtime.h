#pragma once

#include "msys_sandbox_compat/agent.h"

extern "C" __declspec(dllexport) msys_sandbox_compat::AgentState g_agent_state;
extern "C" __declspec(dllexport) BYTE g_agent_thunks[msys_sandbox_compat::hook_count]
                                                    [msys_sandbox_compat::hook_trampoline_bytes];
void register_unwind();
NTSTATUS install_runtime_hooks(msys_sandbox_compat::AgentState &state, uint32_t installed);

// Diagnostic worktree only. Observe the fixed heap window without changing it.
void trace_cygheap_window(msys_sandbox_compat::AgentState &state, bool before_loader);
