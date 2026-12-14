#requires -Version 5.1

# The manual Arm workflows start with a separate setup-msys2 installation per job.
function New-HostedMsys2Policy($Runtime, [string]$Package, [string]$Mode) {
    if ($Mode -ne 'Psec' -or $env:GITHUB_ACTIONS -ne 'true' -or $env:PATHS_RUNNER -ne 'github-hosted' -or
        $env:RUNNER_OS -ne 'Windows' -or $env:RUNNER_ARCH -ne 'ARM64' -or $env:ABI -ne 'arm64' -or
        $env:SUITE -notin 'msys2-relaxed','msys2-relaxed-full','release-preflight' -or
        $env:GITHUB_RUN_ID -notmatch '^[0-9]+$' -or $env:GITHUB_RUN_ATTEMPT -notmatch '^[0-9]+$') {
        throw 'Writable MSYS2 requires a dedicated GitHub-hosted Arm workload job'
    }
    $parent = "C:\shim-msys2-$env:GITHUB_RUN_ID-$env:GITHUB_RUN_ATTEMPT"
    $root = Join-Path $parent 'msys64'
    if ($Runtime.Kind -ne 'msys' -or $Runtime.Root -ne $root) {
        throw "Unexpected MSYS2 installation, expected $root"
    }
    # Inspect each entry before descending. Do not follow junctions or symlinks.
    $base = Get-Item -LiteralPath $parent -Force
    if (!$base.PSIsContainer -or ($base.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
        throw "Unsafe MSYS2 parent: $parent"
    }
    $pending = [Collections.Generic.Stack[IO.DirectoryInfo]]::new()
    $pending.Push((Get-Item -LiteralPath $root -Force))
    while ($pending.Count) {
        $directory = $pending.Pop()
        if ($directory.Attributes -band [IO.FileAttributes]::ReparsePoint) {
            throw "Refusing reparse point: $($directory.FullName)"
        }
        foreach ($item in $directory.EnumerateFileSystemInfos()) {
            if ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) {
                throw "Refusing reparse point: $($item.FullName)"
            }
            if ($item -is [IO.DirectoryInfo]) { $pending.Push($item) }
        }
    }
    $network = @{ingress=@{default='deny';hostLoopback='allow'}}
    if ($env:SUITE -ne 'release-preflight') {
        $network.egress = @{default='allow'}
    }
    return @{
        filesystem=@{readonlyPaths=@($env:SystemRoot,$Package); readwritePaths=@($root)}
        network=$network
    }
}
