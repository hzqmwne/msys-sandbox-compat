# MSYS Sandbox Compat

English | [简体中文](README.zh-CN.md)

[Git for Windows added native AppContainer support](https://github.com/git-for-windows/msys2-runtime/pull/148) for sandboxes such as [MXC ProcessContainer](https://github.com/microsoft/mxc/issues/1061) in the [2.98.0 release candidates](https://github.com/git-for-windows/git/releases/tag/v2.98.0-rc1.windows.1). [Related work in MSYS2](https://github.com/msys2/msys2-runtime/pull/403) is under review. We recommend using the upstream runtime whenever its native support meets your needs.

MSYS Sandbox Compat provides a shim for older runtimes and installations awaiting upstream fixes. The project also documents experiments and implementation details for running MSYS programs in Windows sandboxes on x64 and Arm64, including AppContainer, restricted-token environments, MXC ProcessContainer, and native PSEC.

## Use it

Choose the x64 or ARM64 [0.2.0 package](https://github.com/hzqmwne/msys-sandbox-compat/releases) for your Windows host. Use ARM64 on Windows on Arm even when Bash is x64. Each ZIP contains a standalone shim and `psec-run.exe`, a separate launcher for native PSEC environments.

To build the same two executables, use the Visual Studio C++ x64 tools, the Windows SDK, and either Windows PowerShell 5.1 or PowerShell 7.

```powershell
.\build.ps1 -Configuration Release -Tools -Install
```

Put `msys-sandbox-compat-shim.exe` where the sandbox already allows reads and execution. A local build stages it under `build\package\bin`. From its directory inside the sandbox, put the shim before the target command.

```powershell
.\msys-sandbox-compat-shim.exe -- 'C:\Program Files\Git\usr\bin\bash.exe' --noprofile --norc -c 'echo ready; (echo fork-ok)'
```

Release shims embed x64, ARM64 and ARM64EC agents. The default local build embeds the agent for its build architecture. Use `-h` for options and `--version` for the version. Diagnostics are off by default. Use `--terminal=inherit` when the target should receive stdin, stdout, and stderr directly.

## How it works

| Compatibility area | What the shim does |
| --- | --- |
| Runtime detection and startup | Recognizes AMD64 executables whose normal import table directly names `msys-2.0.dll`. It prepares the agent while the child is suspended. The agent installs the applicable hooks on the child's first entry to `LdrInitializeThunk`. |
| Stack and heap placement | Temporarily reserves the MSYS stack and heap address window during process creation so Windows places its initial allocations elsewhere. The parent releases the window before the child runs, and MSYS allocates its own heaps. |
| EXE and DLL addresses | For fork, the child can remap its main EXE at the parent's actual load address. Cold startup and exec can try the PE preferred address for a non-`DYNAMIC_BASE` MSYS EXE. Eligible DLLs can try their preferred address at section mapping and fall back to the original Windows request. |
| Named IPC and explicit DACLs | Routes named MSYS IPC to the AppContainer namespace or to a private directory for a non-AppContainer restricted tree. For supported explicit DACLs, it grants the restricted SID only missing rights already granted to the user or enabled groups. This also covers caller-supplied process and thread DACLs at creation. |
| Default and startup DACLs | Adapts the DACL that MSYS supplies for its primary token's `TokenDefaultDacl` and for the current process object. Each process resolves its own restricted SID. |
| Native process chains | Relays compatibility through supported native and emulated processes by default. A native process installs only the process-creation hook, which lets a later MSYS descendant receive the full set of applicable hooks. |
| Interactive terminals | Starts an inner ConPTY when needed for low-integrity screen reads and console input writes. It bridges the console streams and passes redirected streams through to the target. The outer terminal keeps its session. |

The hooks are at `ntdll` entry points and use Detours-based instruction relocation and trampolines. The sandbox's file and resource policy stays in force, and the shim leaves the MSYS installation on disk as supplied. See the [design](docs/design.md) for hook scope and fallback rules.

## Compatibility and limits

- Coverage includes Windows x64 and Windows on Arm, native PSEC 1.0 and 1.1, plain AppContainer, and two restricted-token fixtures. See the [policy guide](docs/policy.md) for workload requirements.
- Early runtime recognition covers AMD64 executables with a direct import of `msys-2.0.dll` or `cygwin1.dll`. Runtime releases with different ASLR settings need their own fork and coexistence checks.
- Under tested PSEC settings, inherited disk-file stdout or stderr can crash Bash at startup. Microsoft Store PowerShell also has restrictions when launched from a parent without package identity.

See [tested configurations and known limits](docs/compatibility.md), the [user guide](docs/getting-started.md), the [documentation index](docs/README.md), and the [changelog](CHANGELOG.md).
