#pragma once

#include "msys_sandbox_compat/agent.h"

extern "C" __declspec(dllexport) msys_sandbox_compat::AgentState g_agent_state;
extern "C" __declspec(dllexport) BYTE g_agent_thunks[msys_sandbox_compat::hook_count]
                                                    [msys_sandbox_compat::hook_trampoline_bytes];
void register_unwind();

bool reserve_loader_heap(msys_sandbox_compat::AgentState &state);
void handoff_loader_view(msys_sandbox_compat::AgentState &state, HANDLE process,
                         uintptr_t address, SIZE_T extent);
NTSTATUS install_runtime_hooks(msys_sandbox_compat::AgentState &state, uint32_t installed);

bool within_zero_bits(ULONG_PTR base, SIZE_T size, ULONG_PTR zero);
bool compatible_address_parameters(const msys_sandbox_compat::NativeApi &api,
                                   PMEM_EXTENDED_PARAMETER parameters, ULONG count);
