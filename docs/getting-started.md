# Getting started

## Build

On Windows x64, use Windows PowerShell 5.1 or PowerShell 7 with the Visual Studio C++ x64 tools and Windows SDK.

```powershell
.\build.ps1
.\build.ps1 -Configuration Release -Install
.\build.ps1 -Tools
.\build.ps1 -Tests
```

The local build stores the cache and binaries under `build` and embeds the verified agent for the build architecture. `-Install` stages the executable, documentation and licenses under `build/package`. Release CI uses `MSYS_SANDBOX_COMPAT_AGENT_SET` to embed all three agents in each host executable.

`-Tools` builds `build/tools/psec-run.exe`. Combine `-Tools -Install` to put both standalone executables in `build/package/bin`, as in the release ZIP. `-Tests` builds the launcher for the regression suites and adds the fixtures under `build/tests/bin`. The equivalent CMake options are `MSYS_SANDBOX_COMPAT_BUILD_TOOLS` and `BUILD_TESTING`. Both default to off.

For NMake, `build.ps1` uses CMake's dependency scanner to avoid losing localized MSVC header records. Build from a clean directory after changing the Windows SDK or Visual C++ toolset. Direct CMake builds keep the generator's default dependency tracking.

## Run the PSEC demo

Run `build.ps1 -Tools` first. `run.ps1` creates a PSEC policy for the demo. It grants read access to Windows and the selected Git installation, allows writes under the repository root, and denies access to a test canary. The working directory comes from the caller. The demo uses its own home and temporary directories.

Windows PowerShell 5.1 and PowerShell 7.0–7.2 pass their standard handles directly to the demo. Use PowerShell 7.3 or newer to capture `run.ps1` output in a PowerShell pipeline.

```powershell
.\run.ps1 -GitRoot 'C:\Program Files\Git'
.\run.ps1 -ConPty
.\run.ps1 -NoConPty
.\run.ps1 -ConPty -TerminalSize '120x40'
.\run.ps1 -NoNativeRelay
.\run.ps1 -Raw
```

The default target is Git for Windows' `usr/bin/bash.exe`. That is the MSYS executable. The Bash launcher in the Git root or `bin` directory is a separate entry point. `-Raw` starts the workload without the shim for comparison.

By default the demo runs a short Bash startup, fork, and `uname` check, then exits. It still selects the terminal mode from the standard handles. `-ConPty` opens an interactive Bash session with `/usr/bin:/bin`, `TERM=xterm-256color`, and a UTF-8 locale. Explicit `-CommandArguments` are forwarded as given. Other `-Program` targets run with their usual defaults. `-BinaryDirectory` selects another build's `bin` directory.

The demo gives interactive `powershell.exe` or `pwsh.exe` a writable PSReadLine history file when the only arguments are `-NoProfile`, `-NoLogo`, or `-NoExit`. Calls with `-Command` or `-File` keep their own initialization. The original user history remains subject to PSEC file policy.

## Command-line reference

```text
psec-run.exe --policy=FILE [OPTIONS] -- COMMAND [ARGUMENTS...]
psec-run.exe -h | --help
psec-run.exe -V | --version
msys-sandbox-compat-shim.exe [OPTIONS] -- COMMAND [ARGUMENTS...]
msys-sandbox-compat-shim.exe -h | --help
msys-sandbox-compat-shim.exe -V | --version
```

Choose the x64 or ARM64 package for the Windows host. See the [PSEC policy guide](policy.md) for examples, version selection and unknown-field warnings.

`psec-run.exe` creates a native PSEC 1.0 or 1.1 environment from a policy with MXC-style filesystem, enumeration, and direct network rules. Pass the policy with `--policy=FILE` and put the target command after `--`. Relative executable paths resolve from the working directory, and bare command names use Windows executable search.

Use `--psec-version=auto|1.0|1.1` to select the policy contract. With `--psec-trace=FILE`, Windows records Learning Mode denial events during the run and delivers a raw ETL after the target exits. The launcher requests access and network events when the host reports network capture support. Other supported hosts collect access events. Relative paths resolve from the working directory. The parent directory must exist, and an existing destination is preserved. A successful capture preserves the target's exit code. A requested capture failure returns `1` and reports the error through the configured log file or stderr.

Inspect the ETL with `Get-WinEvent -Path .\denials.etl -Oldest` or Windows Performance Analyzer. Coverage depends on the Windows build and policy. For structured denial reports and broader policy diagnostics, see [MXC Learning Mode](https://github.com/microsoft/mxc/blob/main/docs/learning-mode.md).

Run the shim with a normal token or inside an existing restricted environment. An existing launcher can prepend `msys-sandbox-compat-shim.exe --` to the target command. The shim passes the native command line after `--` through to the target. Relative paths resolve from the working directory, and bare command names use normal Windows search. Put both the shim and the target where the existing policy already permits read and execute access.

Launcher diagnostics default to `off` for both executables. Set `--log-level=error|warning|info|trace` to write diagnostics to stderr. With logging enabled, `--log-file=FILE` appends diagnostics to a separate file. `info` reports startup and exit. The shim's `trace` also reports modules, descendants, and [image mapping](design.md#dll-mapping).

### Compatibility modules

Set module modes with `--modules=NAME:MODE[,NAME:MODE...]`. The `auto` mode follows the applicability of each module. On x64 hosts, `auto` leaves `loader-heap` and `serial-loader` disabled. For example, `--modules=dll-placement:off,exe-placement:off` disables image placement. The demo equivalent is `-Modules dll-placement:off,exe-placement:off`. Each prepared process applies the original choices again. Omitting a module uses its own default. All modules currently default to `auto`. An explicit `auto` overrides the module default and is preserved across ConPTY sessions. Use `on` to try it outside its default host, runtime or creation ABI, including in supported native processes reached by relay. This preserves propagation limits and each operation's prerequisites. Use `off` to disable the module, even when another module shares its hook.

| Module | Behavior |
| --- | --- |
| `heap-window` | Attempts to reserve `[4,64) GiB` during process creation and releases it before startup |
| `loader-heap` | Holds free ranges in `[8,64) GiB` during loading and hands them back for fixed requests. `auto` selects MSYS and Cygwin on Arm hosts |
| `exe-placement` | Uses the parent's base as a hint for the same EXE path, or tries the preferred base for a fixed image |
| `dll-placement` | Tries the preferred address of eligible mappings at both section map entry points |
| `named-objects` | Adapts the named-object paths and ACLs used by the runtime |
| `process-dacl` | Adapts explicit process and thread ACLs and changes to the current process ACL |
| `token-dacl` | Adapts changes to the primary token's default ACL |
| `serial-loader` | Requests one initial loader thread when the caller leaves the count at zero. On Arm hosts, `auto` applies it to ARM64EC creation paths |

Use `--propagation=off` to limit preparation to the explicit target. Use `--native-relay=off` to keep propagation among MSYS and Cygwin processes while leaving native intermediaries to Windows. An explicit nested shim applies its own settings to its target.

### Terminal modes and exit status

The shim tracks the process tree with a Windows job and returns the root process's exit code. `--terminal=auto` inspects stdin, stdout, and stderr separately. If an outer console is available and any stream is a console handle, it creates an inner ConPTY. The target's console streams go to the inner console. Files, pipes, and `NUL` retain their inherited handles. When all three streams are redirected or no outer console is available, auto mode passes the handles directly. `--terminal=inherit` forces direct inheritance. `--terminal=conpty` forces the bridge. The demo equivalents are `-NoConPty` and `-ConPty`. [Eight stream combinations](decisions/0014-conpty-preserve-redirected-stdio.md)

The bridge carries VT input and output. In auto mode it uses the outer viewport's initial dimensions and follows resizes, including when some streams are redirected. When the bridge is active, `--conpty-size=COLSxROWS` keeps its dimensions fixed. Specify two decimal integers from `1` through `32767` separated by a lowercase `x`, such as `120x40`. The demo equivalent is `-TerminalSize`. When a console size is unavailable, the default is `100x30`.

Forced ConPTY accepts VT input from redirected stdin. The target reads from a console handle. When the external file or pipe reaches EOF, the bridge keeps the console connection open. Use `--terminal=inherit` for batch jobs that rely on stdin EOF. If the ConPTY output destination closes or a write fails, the shim ends the session with exit code `1`.

The bridge sets VT modes and UTF-8 code pages for the console directions it uses. When the inner console can represent the outer cursor position, it starts there and preserves already displayed content. The bridge forwards any clear-screen sequence emitted by the application. It drains output before restoring the original console modes and code pages. The waiting host handles its own Ctrl+C notification, and the foreground application responds according to its console settings.

### Native relay

Native relay is on by default for AMD64 and WoW64 roots and intermediate processes. Both architectures can alternate in the launch chain before it reaches AMD64 MSYS. Use `--native-relay=off` or `run.ps1 -NoNativeRelay` to stop automatic propagation at a native process. [Native relay design](design.md#native-relay)

## Run inside an existing sandbox

Use `tests/conpty.ps1 -Environment Existing` from the actual harness to test its inherited context. The script uses that environment's policy and ACLs. See [testing](testing.md) for prerequisites and how to check the applicable access-denied cases.

Creating a new PSEC can fail from a caller that lacks access to the API, for example with `0x800706d9`. Run the demo from a host that can create PSEC, or run the shim inside an environment already created by your launcher. The demo reports failure if native PSEC creation fails.

See [compatibility](compatibility.md) for limits tied to specific Windows and MSYS versions.
