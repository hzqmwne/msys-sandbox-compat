#requires -Version 5.1
param([Parameter(Mandatory)][string]$PackageDirectory,
      [Parameter(Mandatory)][string]$RuntimeRoot,
      [Parameter(Mandatory)][string]$WorkDirectory,
      [Parameter(Mandatory)][string]$EvidenceDirectory,
      [string]$PsecLauncher,
      [ValidateSet('Ordinary','Psec')][string]$Mode)
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot '../../../tests/common.ps1')
$package = (Resolve-Path -LiteralPath $PackageDirectory).Path
$runtime = Get-TestRuntime $RuntimeRoot
$state = New-TestWorkDirectory 'msys2-aslr' $WorkDirectory
New-Item -ItemType Directory -Force $EvidenceDirectory | Out-Null
$stage = (Join-Path $PSScriptRoot 'stage-msys2-aslr.sh').Replace('\','/')
$prep = New-TestProcessInfo $runtime.Bash @('--noprofile','--norc',$stage) $state
$prep.EnvironmentVariables['PATH'] = $runtime.Bin + ';' + (Join-Path $env:SystemRoot 'System32')
$result = Invoke-TestProcess $prep 30000
Save-TestOutput $result $EvidenceDirectory "aslr-$Mode-setup"
if ($result.ExitCode) { throw "ASLR fixture setup failed: $($result.Error)" }
$shim = Join-Path $package 'bin/msys-sandbox-compat-shim.exe'
$fixture = Join-Path $state 'aslr'
$iterations = if ($Mode -eq 'Psec') { '20' } else { '300' }
$arguments = @($shim,'--terminal=inherit','--',(Join-Path $fixture 'usr/bin/plain-bash.exe'),
    '--noprofile','--norc','/soak.sh',$iterations)
if ($Mode -eq 'Psec') {
    $launcher = if ($PsecLauncher) { (Resolve-Path -LiteralPath $PsecLauncher).Path }
                else { Join-Path $package 'bin/psec-run.exe' }
    $policy = Join-Path $state 'policy.json'
    Write-TestJson $policy @{filesystem=@{readonlyPaths=@($env:SystemRoot,$package,$fixture);
        readwritePaths=@((Join-Path $fixture 'tmp'))}}
    $arguments = @("--policy=$policy",'--psec-version=1.0','--log-level=info','--') + $arguments
} else {
    $launcher = $shim
    $arguments = $arguments[1..($arguments.Length - 1)]
}
$info = New-TestProcessInfo $launcher $arguments $fixture
$info.EnvironmentVariables['MSYS'] = 'high_entropy_va:always'
$result = Invoke-TestProcess $info 300000
Save-TestOutput $result $EvidenceDirectory "aslr-$Mode"
Write-Output $result.Output
if ($result.ExitCode -or $result.Output -notmatch "(?m)^0/$iterations runs failed\r?$" -or
    ($Mode -eq 'Psec' -and !$result.Error.Contains('[PSEC] native contract=1.0'))) {
    throw "Upstream ASLR regression in $Mode failed: $($result.Error)"
}
