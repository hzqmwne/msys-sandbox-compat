# Detours disassembler provenance

Upstream [Microsoft Detours](https://github.com/microsoft/Detours) at
`cb7bae55bcb2cf734ca77547602bfbe239d033e8`, under the [MIT license](../LICENSE.detours).

`detours.h` is unchanged. `disasm.cpp` keeps the upstream instruction tables and
uses the offline x64 decoder. The `MSYS_COMPAT_DETOURS_X64` build uses bounded
local instruction bytes with target-process addresses, reports relocation
overflow, and leaves indirect operands pointing to their original slots. It
omits the local-process module lookup and last-error APIs. The hook planner
handles instruction blocks, internal branches, and the entry patch. Its
MinHook-derived chaining policy retains the [original license](../LICENSE.minhook).
