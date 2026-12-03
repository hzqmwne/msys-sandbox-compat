# Detours disassembler provenance

Upstream [Microsoft Detours](https://github.com/microsoft/Detours) at
`cb7bae55bcb2cf734ca77547602bfbe239d033e8`, under the [MIT license](../LICENSE.detours).

`detours.h` is unchanged. `disasm.cpp` keeps the upstream instruction tables and
uses the offline x64 decoder. The `MSYS_COMPAT_DETOURS_X64` build uses bounded
local instruction bytes with target-process addresses, reports relocation
overflow, and leaves indirect operands pointing to their original slots. It
omits the local-process module lookup and last-error APIs.

The `MSYS_COMPAT_DETOURS_ARM64` offline build separates local bytes from
target-process PCs. It keeps an in-range literal load pointing to its original
address and rejects an out-of-range literal instead of reading remote memory.
`src/core/hook_detours_arm64.cpp` plans a single aligned entry branch, relocates
the displaced instruction, and adds a direct continuation branch. The planner
rejects expansions that would need to modify x17.

`src/core/hook_detours.cpp` adapts the x64 trampoline layout from `DetourAttachEx`
and the x64 jump helpers in upstream `src/detours.cpp`. It records the relocated
instruction boundaries, remaps internal branches, and stores continuation and
far-branch addresses after the emitted code. Existing entry jumps stay in the
trampoline, including indirect jumps that continue to reference their original
pointer slots.

To update, compare the vendored `disasm.cpp` to the recorded upstream revision
and reapply the offline x64 and ARM64 changes to the new source. Review the
upstream trampoline code against the two planners in `src/core/`, update the pin, and
run `inline-hook`, the agent image verifier, and the x64 integration suite.
