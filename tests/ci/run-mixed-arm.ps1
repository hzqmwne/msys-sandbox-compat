#requires -Version 5.1
param([Parameter(Mandatory)][string]$BuildRoot,
      [Parameter(Mandatory)][string]$GitRoot,
      [Parameter(Mandatory)][string]$WorkDirectory,
      [Parameter(Mandatory)][string]$EvidenceDirectory,
      [string]$PsecLauncher)
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot '../common.ps1')

$BuildRoot = (Resolve-Path $BuildRoot).Path
$runtime = Get-TestRuntime $GitRoot
$shim = Join-Path $BuildRoot 'packages/x64/bin/msys-sandbox-compat-shim.exe'
$bridge = Join-Path $BuildRoot 'fixtures/arm64/tests/bin/native-bridge.exe'
$work = Join-Path (Resolve-Path -LiteralPath $WorkDirectory).Path ('mixed-arm-' + [guid]::NewGuid())
New-Item -ItemType Directory -Path $work,"$work/tmp","$work/home" | Out-Null
$evidence = (New-Item -ItemType Directory -Path $EvidenceDirectory -Force).FullName
$child = Join-Path $work 'fork.sh'
[IO.File]::WriteAllText($child, @'
set -eu
test "$( (/usr/bin/uname -s >/dev/null; printf fork-ok) )" = fork-ok
echo MIXED-ARM-FORK-PASS
exit 37
'@.Replace("`r`n", "`n") + "`n")
$outer = Join-Path $work 'start.sh'
[IO.File]::WriteAllText($outer, @'
set -eu
"$1" --relay --suspended 0 "$2" --noprofile --norc "$3"
'@.Replace("`r`n", "`n") + "`n")
$log = Join-Path $work 'mixed-arm.log'
$forwardSlash = @($outer, $bridge, $runtime.Bash, $child) | ForEach-Object { $_.Replace('\','/') }
$arguments = @('--native-relay=on','--terminal=inherit','--log-level=trace',"--log-file=$log",
    '--',$runtime.Bash,'--noprofile','--norc') + $forwardSlash

$info = New-TestProcessInfo $shim $arguments $work
if ($PsecLauncher) {
    $policy = Join-Path $work 'psec.json'
    $canary = Join-Path $work 'canary.txt'
    [IO.File]::WriteAllText($canary, 'mixed-arm')
    Write-TestJson $policy @{filesystem=@{readonlyPaths=@($env:SystemRoot,$runtime.Root,
        (Split-Path $shim -Parent),(Split-Path $bridge -Parent)); readwritePaths=@($work); deniedPaths=@($canary)}}
    $contract = Get-TestPsecContract $PsecLauncher $work
    $info = New-TestProcessInfo $PsecLauncher (@("--policy=$policy","--psec-version=$contract",'--log-level=info','--',$shim) + $arguments) $work
}
$result = Invoke-TestProcess $info 90000
Save-TestOutput $result $evidence 'mixed-arm'
$result.Output
$result.Error
if (Test-Path -LiteralPath $log) {
    Copy-Item -LiteralPath $log -Destination $evidence
    Get-Content -LiteralPath $log
}
if ($PsecLauncher -and !(Test-PsecContractLog $result $contract)) {
    throw "Mixed relay did not report native PSEC $contract"
}
if ($result.ExitCode -ne 37 -or $result.Output -notmatch '(?m)^MIXED-ARM-FORK-PASS\r?$' -or
    $result.Error -notmatch '(?m)^\[bridge-mode\] suspended-preserved=1\r?$') {
    throw "AMD64 Bash through the native ARM64 relay failed (exit $($result.ExitCode))"
}
