#requires -Version 5.1

function Get-Msys2SharedMemoryPath($Runtime, [string]$State, [string]$Logs) {
    $cygpath = Join-Path $Runtime.Bin 'cygpath.exe'
    $mapping = Invoke-TestProcess (New-TestProcessInfo $cygpath @('-aw','/dev/shm') $State) 30000 -CaptureTimeout
    Save-TestOutput $mapping $Logs 'cygpath'
    if ($mapping.TimedOut -or !$mapping.OutputComplete -or $mapping.ExitCode) {
        throw "Cannot map /dev/shm with cygpath (exit=$($mapping.ExitCode), timeout=$($mapping.TimedOut))"
    }
    # Accept only the runtime's own dev/shm. Never grant a substitute or follow a junction.
    $mapped = $mapping.Output.Trim()
    $expected = Join-Path $Runtime.Root 'dev\shm'
    if ($mapped -ne $expected) { throw "Unexpected /dev/shm mapping '$mapped', expected '$expected'" }
    foreach ($path in $Runtime.Root,(Join-Path $Runtime.Root 'dev'),$mapped) {
        if (!(Test-Path -LiteralPath $path -PathType Container)) { throw "Missing directory '$path' for /dev/shm" }
        if ((Get-Item -LiteralPath $path -Force).Attributes -band [IO.FileAttributes]::ReparsePoint) {
            throw "Refusing reparse point '$path' for /dev/shm"
        }
    }
    return $mapped
}
