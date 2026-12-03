#requires -Version 5.1
param([Parameter(Mandatory)][string]$BuildRoot,
      [string]$GitRoot)
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot '../../../tests/common.ps1')

$BuildRoot = (Resolve-Path $BuildRoot).Path
if (!$GitRoot) { $GitRoot = Join-Path $BuildRoot 'arm-runtime/git' }
$runtime = Get-TestRuntime $GitRoot
$shim = Join-Path $BuildRoot 'x64-runtime/bin/msys-sandbox-compat-shim.exe'
$bridge = Join-Path $BuildRoot 'arm64/tests/bin/native-bridge.exe'
$homeRoot = Join-Path $BuildRoot 'arm-runtime'
$work = New-TestWorkDirectory 'mixed-arm' $homeRoot
$evidence = (New-Item -ItemType Directory -Path (Join-Path $homeRoot 'evidence') -Force).FullName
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
$log = Join-Path $evidence 'mixed-arm.log'
$forwardSlash = @($outer, $bridge, $runtime.Bash, $child) | ForEach-Object { $_.Replace('\','/') }
$arguments = @('--native-relay=on','--terminal=inherit','--log-level=trace',"--log-file=$log",
    '--',$runtime.Bash,'--noprofile','--norc') + $forwardSlash
$result = Invoke-TestProcess (New-TestProcessInfo $shim $arguments $work) 90000
Save-TestOutput $result $evidence 'mixed-arm'
$result.Output
$result.Error
if (Test-Path -LiteralPath $log) { Get-Content -LiteralPath $log }
if ($result.ExitCode -ne 37 -or $result.Output -notmatch '(?m)^MIXED-ARM-FORK-PASS\r?$' -or
    $result.Error -notmatch '(?m)^\[bridge-mode\] suspended-preserved=1\r?$') {
    throw "AMD64 Bash through the native ARM64 relay failed (exit $($result.ExitCode))"
}
