#requires -Version 5.1
param([Parameter(Mandatory)][string]$FixtureDirectory,
      [Parameter(Mandatory)][string]$WorkDirectory,
      [Parameter(Mandatory)][string]$EvidenceDirectory)
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot '../common.ps1')

$arch = [Runtime.InteropServices.RuntimeInformation]::ProcessArchitecture
if ($arch -ne 'Arm64') { throw "Expected native ARM64 PowerShell, found $arch" }
Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
public static class LoaderExports {
    [DllImport("kernel32.dll", CharSet=CharSet.Unicode, ExactSpelling=true)]
    public static extern IntPtr GetModuleHandleW(string module);
    [DllImport("kernel32.dll", CharSet=CharSet.Ansi, ExactSpelling=true)]
    public static extern IntPtr GetProcAddress(IntPtr module, string name);
}
'@
$ntdll = [LoaderExports]::GetModuleHandleW('ntdll.dll')
$exports = foreach ($name in 'LdrInitializeThunk','RtlUserThreadStart','NtCreateUserProcess') {
    $address = [LoaderExports]::GetProcAddress($ntdll,$name)
    if ($address -eq [IntPtr]::Zero) { throw "Missing native export $name" }
    $bytes = New-Object byte[] 8
    [Runtime.InteropServices.Marshal]::Copy($address,$bytes,0,$bytes.Length)
    '{0}-rva={1:x} bytes={2}' -f $name,($address.ToInt64()-$ntdll.ToInt64()),[BitConverter]::ToString($bytes).Replace('-','').ToLowerInvariant()
}
New-Item -ItemType Directory -Force $EvidenceDirectory | Out-Null
[IO.File]::WriteAllLines((Join-Path $EvidenceDirectory 'arm64-exports.txt'),[string[]]$exports)
Write-Output $exports

$debugger = Join-Path ${env:ProgramFiles(x86)} 'Windows Kits/10/Debuggers/arm64/cdb.exe'
if (Test-Path -LiteralPath $debugger -PathType Leaf) {
    $state = New-TestWorkDirectory 'arm64-debugger' $WorkDirectory
    $probe = Join-Path (Resolve-Path -LiteralPath $FixtureDirectory).Path 'native-probe.exe'
    $symbols = Join-Path $state 'symbols'
    $commands = Join-Path $state 'startup.cdb'
    [IO.File]::WriteAllLines($commands,@('.echo ARM64EC_INITIAL_BREAK','kv 12','.effmach arm64',
        '.echo ARM64_INITIAL_BREAK','kv 12','x ntdll!*LdrInitializeThunk*','q'))
    $arguments = @('-G','-y',"srv*$symbols*https://msdl.microsoft.com/download/symbols",'-cf',$commands,
        $probe,'--startup-entries')
    $result = Invoke-TestProcess (New-TestProcessInfo $debugger $arguments $state) 90000
    Save-TestOutput $result $EvidenceDirectory 'arm64-initial-break'
    Write-Output $result.Output
    Write-Output $result.Error
    if ($result.ExitCode -ne 0 -or $result.Output -notmatch '(?m)^ARM64_INITIAL_BREAK\r?$') {
        throw 'CDB did not reach the native stack capture command'
    }
} else {
    Write-Output 'Native cdb.exe is unavailable on this image'
}
