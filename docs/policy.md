# PSEC policy guide

[Getting started](getting-started.md) · [MXC ProcessContainer](mxc-compatibility.md) · [Microsoft MXC schema](https://github.com/microsoft/mxc/blob/main/docs/schema.md)

Use `psec-run.exe` to create a native PSEC environment. If a launcher such as MXC has already created the environment, put the shim before the program and configure access in that launcher. The shim leaves the filesystem and network policy in force.

## Start with the workspace

For a Git Bash session, save the following as UTF-8 JSON without a BOM. Replace the paths with existing absolute Windows paths. Start in the workspace and put HOME, temporary files and build outputs in writable subdirectories. The JSON grants access but does not set environment variables.

```json
{
  "filesystem": {
    "readonlyPaths": ["C:\\Windows", "C:\\Program Files\\Git", "C:\\Tools\\Compat"],
    "readwritePaths": ["C:\\Work\\Demo"],
    "deniedPaths": ["C:\\Work\\Demo\\private"]
  }
}
```

Launch with `psec-run.exe --policy=policy.json -- msys-sandbox-compat-shim.exe -- COMMAND`. Check that the target can create a scratch file and cannot open a known file in the denied directory. For the runnable example with its own home and temporary directories, see [the demo](getting-started.md).

## Sharing fields with MXC

Reuse the supported fields from an MXC policy. The file consumed by this launcher starts at the policy object. An outer configuration wrapper, a proxy and backend settings do not configure PSEC through this tool.

| Fields | Behavior |
| --- | --- |
| `filesystem.readonlyPaths`, `readwritePaths`, `deniedPaths` | Use absolute paths. Include tools and runtime files as well as the workspace. |
| `processContainer.filesystem.enumeratePaths` | PSEC 1.1. Test traversal, listing and changing directories separately. |
| `network.egress.default`, `allow`, `deny` | Direct outbound policy. Rules support numeric CIDR destinations and ports. |
| `network.ingress.default`, `hostLoopback` | General inbound access and host loopback are independent. Allowing either needs 1.1. |

With `--psec-version=auto`, the launcher selects the lowest contract needed by the policy. Use `--psec-version=1.1` for a reproducible 1.1 test on a supported system. Unknown fields generate warnings on stderr and are ignored. A misspelled restriction may therefore have no effect. Review warnings and verify an expected denial before relying on the policy. Invalid values for recognized fields still fail validation. A nonempty network rule containing only unknown keys is skipped. If every entry in a supplied destination or port filter is unrecognized, the launcher skips that rule. A partially recognized rule uses only its supported fields.

## Networked builds

Network actions default to deny. For local socket tests, enable only `network.ingress.hostLoopback` if needed. This allows contact with host services. The launcher rejects host loopback together with nonempty egress allow or deny rule lists.

The following fragment also allows outbound connections. Merge it into the filesystem example only for a workload that needs both capabilities, such as an isolated CI installation that downloads dependencies and runs socket tests. It permits more destinations than a package mirror alone.

```json
{
  "network": {
    "egress": { "default": "allow" },
    "ingress": { "default": "deny", "hostLoopback": "allow" }
  }
}
```

## Troubleshoot a workload

Keep the runtime, command, working directory and inputs fixed. Compare the host, PSEC alone and PSEC with the shim. Verify that the shell reached the test before comparing exits. Change one grant at a time and capture the first failed operation. Use [Learning Mode](getting-started.md) when available.

- **Listing works but changing directories fails.** In an [Arm comparison](https://github.com/hzqmwne/msys-sandbox-compat/actions/runs/49342662211), opening a directory for traversal succeeded while `SetCurrentDirectoryW` returned error 5 with and without the shim. A write grant for that directory allowed the change. On another x64 host read access sufficed. Check the actual directory, including any helper directories entered by libtoolize.
- **Absolute paths fail during package builds.** In an [m4 build](https://github.com/hzqmwne/msys-sandbox-compat/actions/runs/49248294489), granting drive-root enumeration made `stat /c` succeed while `mkdir -p` still failed. Try a dedicated writable build subtree inside a disposable runtime. Keep shared installations read-only.
- **POSIX IPC fails.** Check `cygpath -aw /dev/shm` against the intended installation. Named semaphores and shared memory used this on-disk directory in the tested MSYS2 package. Test write access there separately from host loopback for socket pairs.
- **A build stops at a download.** Check name resolution and package availability independently of compiler and fork tests. In the [online Arm run](https://github.com/hzqmwne/msys-sandbox-compat/actions/runs/49368502996), the keyring group passed. PyO3 0.27.2 downloaded successfully but rejected Python 3.15 because its maximum supported version was 3.14.
- **The runtime group fails after path tests.** All 144 path conversions passed in that run. The [junction creation command](https://github.com/msys2/msys2-tests/blob/226d005ca5821c577e4a9c1c4dd167a69a1e6cb4/runtime/symlinks/make-menagerie.sh#L20) then reported access denied. Native `cmd` also failed to create a junction in a writable PSEC workspace on a separate x64 host. Check this operation separately from file creation.
