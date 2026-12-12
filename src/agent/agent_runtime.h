#pragma once

#include "msys_sandbox_compat/agent.h"

extern "C" __declspec(dllexport) msys_sandbox_compat::AgentState g_agent_state;
extern "C" __declspec(dllexport) BYTE g_agent_thunks[msys_sandbox_compat::hook_count]
                                                    [msys_sandbox_compat::hook_trampoline_bytes];
void register_unwind();

bool reserve_loader_heap(msys_sandbox_compat::AgentState &state);
bool loader_heap_self(const msys_sandbox_compat::NativeApi &api, HANDLE process);
void handoff_loader_view(msys_sandbox_compat::AgentState &state, uintptr_t address, SIZE_T extent);
NTSTATUS install_runtime_hooks(msys_sandbox_compat::AgentState &state, uint32_t installed);
