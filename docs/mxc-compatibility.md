# MSYS compatibility in MXC ProcessContainer

Prefer Git for Windows with the [AppContainer fix](https://github.com/git-for-windows/msys2-runtime/pull/148) when it meets your needs. The [MSYS2 changes](https://github.com/msys2/msys2-runtime/pull/403) are under review. For older runtimes, invoke the shim inside MXC. See the [PSEC policy guide](policy.md) for shared policy fields.

## Tested command

Run this on the host with a ProcessContainer policy that permits reading and executing the shim and MSYS installation.

```powershell
.\wxc-exec.exe --config .\policy.json -- 'C:\tools\msys-sandbox-compat-shim.exe' -- 'C:\msys64\usr\bin\bash.exe' --noprofile --norc -c 'echo ready; (echo fork-ok); echo pipe-ok | /usr/bin/tr a-z A-Z'
```

On Windows 11 x64 `26300.9974`, with `wxc-exec.exe 1.1.0+6a89e69c` using the native `base-container` tier, stock MSYS2 `3.6.12-1` hit `STATUS_ACCESS_DENIED` (`0xC0000022`) in `NtCreateDirectoryObject` and exited with `0xC0000142`. With the same read-only policy and the v0.1.0 shim, the example printed `ready`, `fork-ok`, and `PIPE-OK` and exited with code `0`. [Original MXC report](https://github.com/microsoft/mxc/issues/1061)

## Compatibility in 0.2.0

The v0.1.0 result above is a historical comparison. Version 0.2.0 selects an embedded agent for each target ABI. Creation-time reservations and loader placeholders have separate controls. Named events use the explicit runtime parent directory, and both pipe endpoints use consistent path rules. See [design](design.md) and [compatibility](compatibility.md).

### Plain AppContainer in the current shim

The current shim uses `LOCAL\` for matching AppContainer pipe creation and client opens. On the tested Windows build, native PSEC resolved an unprefixed pipe to the same package path, while plain AppContainer denied its creation. [Current compatibility results](compatibility.md#plain-appcontainer) · [Pipe behavior](design.md#object-access-and-hooks)

## Known gaps in v0.1.0

- **Shared DLL state and named objects.** Processes loading the same MSYS DLL file can still share its writable `.cygwin_` section after BaseNamedObjects (BNO) redirection puts their named objects in separate IPC namespaces. Matching DLL bases can avoid stale `wincap.caps` pointers in this case. The runtime still needs to give its Winsock event table and the mutexes that protect it the same sharing scope. The upstream series proposes moving the table and its serial counter into a named section alongside those mutexes. [Shared image sections](compatibility.md#shared-msys-image-sections) · [Runtime PR #403](https://github.com/msys2/msys2-runtime/pull/403)
- **Inherited disk-file stdout or stderr.** In the tested Git for Windows MSYS 3.6.10 setup, Bash can crash in `fstat` at startup after PSEC denies `QueryDosDeviceW` during descriptor setup. The runtime needs to handle that denial without crashing. DOS-volume lookups inside BaseContainer are also being tracked on the Windows/MXC side. [Disk-file redirection](compatibility.md#disk-file-redirection-under-psec) · [MXC #1464](https://github.com/microsoft/mxc/issues/1464)
- **Packaged PowerShell.** In the tested PSEC setup, an unpackaged parent already inside the container failed to launch Microsoft Store PowerShell because Windows package activation was denied. The activation path needs a Windows/PSEC fix. [Packaged PowerShell results](compatibility.md#microsoft-store-powershell-under-psec) · [MXC #1758](https://github.com/microsoft/mxc/issues/1758)
- **Input after resize.** In the tested Windows Terminal Git Bash session, typing immediately after resizing the window occasionally dropped the first character. [Compatibility notes](compatibility.md#msys-and-windows-versions)
