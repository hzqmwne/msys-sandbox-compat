#requires -Version 5.1
param([Parameter(Mandatory)][string]$PackageDirectory,
      [Parameter(Mandatory)][string]$BinaryDirectory,
      [Parameter(Mandatory)][string]$SuiteDirectory,
      [Parameter(Mandatory)][string]$RuntimeRoot,
      [Parameter(Mandatory)][string]$WorkDirectory,
      [Parameter(Mandatory)][string]$EvidenceDirectory,
      [Parameter(Mandatory)][ValidateSet('Token','Psec')][string]$Mode)
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot '../common.ps1')

# Match msys2/msys2-tests run-tests.sh at the workflow's UPSTREAM_REF.
$groups = 'toolchain rust python cmake autotools golang fortran ruby perl nodejs runtime ada tools makepkg libtool gettext keyring'
$cases = @(
    if ($Mode -eq 'Psec') {
        foreach ($probe in 'socketpair','asyncio','loopback','perl') {
            foreach ($context in 'host','host-shim','psec','psec-shim') {
                [pscustomobject]@{Name="$probe-$context"; Probe=$probe; Context=$context; Limit=30000}
            }
        }
    }
    foreach ($group in $groups.Split(' ')) {
        [pscustomobject]@{Name=$group; Probe=''; Context="$Mode-shim"; Limit=360000}
    }
)
$evidence = (New-Item -ItemType Directory -Force -Path $EvidenceDirectory).FullName
$summary = Join-Path $evidence 'summary.json'
foreach ($case in $cases) {
    Add-Member -InputObject $case -NotePropertyMembers @{
        Status='not-run'; ExitCode=$null; Detail=''; DurationMs=$null; OutputComplete=$null
    }
}
Write-TestJson $summary $cases
$runtime = Get-TestRuntime $RuntimeRoot
$package = (Resolve-Path -LiteralPath $PackageDirectory).Path
$shimPath = Join-Path $package 'bin/msys-sandbox-compat-shim.exe'
$psec = Join-Path $package 'bin/psec-run.exe'
$contract = $null

function Invoke-Msys2Diagnostic($Case, [string]$Logs) {
    $state = if ($Mode -eq 'Psec') {
        New-Msys2PsecState $runtime.Root $Case.Name
    } else {
        New-TestWorkDirectory $Case.Name $WorkDirectory
    }
    $bootstrap = @'
set -eu
export MSYSTEM=MSYS PATH=/usr/bin:/usr/bin/core_perl:/opt/bin:/bin
export HOME="$PWD/home" TMPDIR="$PWD/tmp" TMP="$PWD/tmp" TEMP="$PWD/tmp"
export CC=gcc CXX=g++ FC=gfortran
'@
    if ($Case.Probe) {
        if ($Case.Probe -eq 'perl') {
            Copy-Item -LiteralPath "$PSScriptRoot/msys2-socketpair.pl" -Destination $state
            $command = 'exec perl ./msys2-socketpair.pl'
        } else {
            Copy-Item -LiteralPath "$PSScriptRoot/msys2-sockets.py" -Destination $state
            $command = 'exec python -u ./msys2-sockets.py ' + $Case.Probe
        }
        $marker = '(?m)^PROBE-PASS\r?$'
    } else {
        $suite = (New-Item -ItemType Directory -Path (Join-Path $state 'suite')).FullName
        Get-ChildItem -LiteralPath $SuiteDirectory -Force | Where-Object Name -notin '.git','.github' |
            Copy-Item -Destination $suite -Recurse -Force
        $command = 'cd ./suite && echo "::group::test: $1" && exec make -C "$PWD" -j "$1"'
        $marker = '(?m)^::group::test: ' + $Case.Name + '\r?$'
    }
    $scriptText = $bootstrap.Replace([string][char]13,'') + [char]10 + $command
    $argv = @($runtime.Bash,'--noprofile','--norc','-c',$scriptText,'diagnostic',$Case.Name)
    $shim = $shimPath
    $prefix = @()
    if ($Mode -eq 'Token') {
        $staged = Initialize-RestrictedTestFiles $BinaryDirectory $state $shim
        $shim = Join-Path $staged 'msys-sandbox-compat.exe'
        $launcher = Join-Path (Get-TestFixtureDirectory $BinaryDirectory) 'restricted-run.exe'
        $prefix = @($launcher,'write',$state,'--timeout-ms=420000')
    } elseif ($Case.Context -like 'psec*') {
        if (!$script:contract) { $script:contract = Get-TestPsecContract $psec $WorkDirectory }
        $policy = Join-Path $state 'policy.json'
        Write-TestJson $policy @{filesystem=@{readonlyPaths=@($env:SystemRoot,$runtime.Root,$package);
            readwritePaths=@((Split-Path -Parent $state))}}
        $prefix = @($psec,"--policy=$policy","--psec-version=$contract",'--log-level=info','--')
    }
    if ($Case.Context -like '*-shim') {
        $prefix += @($shim,'--terminal=inherit','--')
    }
    $argv = $prefix + $argv
    $info = New-TestProcessInfo $argv[0] $argv[1..($argv.Count-1)] $state
    $info.EnvironmentVariables['MSYSTEM'] = 'MSYS'
    $info.EnvironmentVariables['MSYS2_PATH_TYPE'] = 'strict'
    $info.EnvironmentVariables['CHERE_INVOKING'] = '1'
    $info.EnvironmentVariables['TMPDIR'] = (Join-Path $state 'tmp').Replace('\','/')
    $result = Invoke-TestProcess $info $Case.Limit -CaptureTimeout
    $Case.ExitCode = $result.ExitCode
    $Case.OutputComplete = $result.OutputComplete
    Save-TestOutput $result $Logs 'workload'
    if ($result.TimedOut) {
        $Case.Status = 'timeout'
    } elseif (!$result.OutputComplete) {
        $Case.Status = 'output-timeout'
    } elseif ($Case.Context -like 'psec*' -and !(Test-PsecContractLog $result $contract)) {
        throw 'Missing native PSEC contract'
    } elseif ($Case.Context -eq 'psec') {
        # Raw PSEC is a control. Require a completed workload, including when it crashed.
        $exit = [int64]$result.ExitCode -band 4294967295L
        if ($result.Error -notmatch "(?m)^\[PSEC\] exit=$exit\r?$") {
            throw 'Missing raw PSEC workload exit'
        }
        $Case.Status = 'control'
        $Case.Detail = if ($result.ExitCode -eq 0 -and $result.Output -match $marker) {
            'passed'
        } else { 'failed' }
    } elseif ($result.ExitCode -ne 0) {
        $Case.Status = 'failed'
    } elseif ($result.Output -notmatch $marker) {
        throw 'Missing workload marker'
    } elseif ($Mode -eq 'Token' -and $result.Error -notmatch '\[restricted\] mode=write .*appcontainer=0') {
        throw 'Missing restricted token marker'
    } else {
        $Case.Status = 'passed'
    }
}

foreach ($case in $cases) {
    $watch = [Diagnostics.Stopwatch]::StartNew()
    $case.Status = 'running'
    Write-TestJson $summary $cases
    Write-Host "Running $($case.Name) under $($case.Context)"
    try {
        $logs = (New-Item -ItemType Directory -Force -Path (Join-Path $evidence $case.Name)).FullName
        Invoke-Msys2Diagnostic $case $logs
    } catch {
        $case.Status = 'error'
        $case.Detail = $_.Exception.Message
    }
    $case.DurationMs = $watch.ElapsedMilliseconds
    Write-TestJson $summary $cases
    Write-Host "$($case.Name) $($case.Status) exit=$($case.ExitCode) $($case.Detail)"
}
if ($cases | Where-Object Status -notin 'passed','control') {
    throw "MSYS2 diagnostics failed. See $summary"
}
