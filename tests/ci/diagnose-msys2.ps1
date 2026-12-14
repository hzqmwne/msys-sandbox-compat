#requires -Version 5.1
param([Parameter(Mandatory)][string]$PackageDirectory,
      [Parameter(Mandatory)][string]$BinaryDirectory,
      [Parameter(Mandatory)][string]$SuiteDirectory,
      [Parameter(Mandatory)][string]$RuntimeRoot,
      [Parameter(Mandatory)][string]$WorkDirectory,
      [Parameter(Mandatory)][string]$EvidenceDirectory,
      [Parameter(Mandatory)][ValidateSet('Token','Psec')][string]$Mode,
      [switch]$ReleasePreflight,
      [switch]$PolicyComparison,
      [switch]$WritableRuntime)
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot '../common.ps1')
. (Join-Path $PSScriptRoot 'msys2-shared-memory.ps1')

# Match msys2/msys2-tests run-tests.sh at the workflow's UPSTREAM_REF.
$groups = 'toolchain rust python cmake autotools golang fortran ruby perl nodejs runtime ada tools makepkg libtool gettext keyring'
function Get-PolicyCases {
    $network = 'socketpair','asyncio','loopback','perl','toolchain','gettext'
    $filesystem = 'cd-root','list-aux','autotools','runtime'
    foreach ($target in ($network + $filesystem)) {
        $variants = if ($target -in $network) { 'baseline','loopback' } else { 'baseline','enumerate' }
        if ($target -eq 'toolchain') { $variants += 'loopback-shm' }
        if ($target -in $filesystem -or $target -in 'toolchain','gettext') { $variants += 'host' }
        $isGroup = $target -in 'toolchain','gettext','autotools','runtime'
        foreach ($variant in $variants) {
            [pscustomobject]@{
                Name="$target-$variant"; Target=$target; Policy=$variant
                Context=if ($variant -eq 'host') { 'host' } else { 'psec-shim' }
                Probe=if ($isGroup) { '' } else { $target }
                Limit=if ($isGroup) { 360000 } else { 30000 }
            }
        }
    }
}

if ($WritableRuntime -and $PolicyComparison) { throw 'Choose one diagnostic policy' }
if ($ReleasePreflight) {
    if ($WritableRuntime -or $PolicyComparison -or $env:SUITE -ne 'release-preflight') {
        throw 'Release preflight requires its own workload policy'
    }
    $groups = 'toolchain rust cmake autotools golang fortran ruby perl nodejs ada'
    $expectedCount = 13
    if ($Mode -eq 'Psec' -and $env:ABI -eq 'arm64') {
        $groups += ' tools'
        $expectedCount = 14
        $WritableRuntime = $true
    } elseif ($Mode -ne 'Token' -or $env:ABI -ne 'x64') {
        throw 'Expected x64 Token or arm64 PSEC for release preflight'
    }
    $groups += ' makepkg libtool gettext'
}
$cases = @(
    if ($PolicyComparison) {
        if ($Mode -ne 'Psec') { throw 'Policy comparisons require PSEC' }
        Get-PolicyCases
    } else {
        if ($Mode -eq 'Psec' -and !$WritableRuntime) {
            foreach ($probe in 'socketpair','asyncio','loopback','perl') {
                foreach ($context in 'host','host-shim','psec','psec-shim') {
                    [pscustomobject]@{Name="$probe-$context"; Probe=$probe; Context=$context; Limit=30000}
                }
            }
        }
        foreach ($group in $groups.Split(' ')) {
            [pscustomobject]@{Name=$group; Probe=''; Context="$Mode-shim"; Limit=360000}
        }
    }
)
$evidence = (New-Item -ItemType Directory -Force -Path $EvidenceDirectory).FullName
$summary = Join-Path $evidence 'summary.json'
foreach ($case in $cases) {
    Add-Member -InputObject $case -NotePropertyMembers @{
        Status='not-run'; ExitCode=$null; Detail=''; DurationMs=$null; OutputComplete=$null; ShellStarted=$false
    }
}
Write-TestJson $summary $cases
$runtime = Get-TestRuntime $RuntimeRoot
$package = (Resolve-Path -LiteralPath $PackageDirectory).Path
$shimPath = Join-Path $package 'bin/msys-sandbox-compat-shim.exe'
$psec = Join-Path $package 'bin/psec-run.exe'
$contract = if ($PolicyComparison -or $WritableRuntime) { '1.1' } else { $null }
if ($WritableRuntime) {
    . (Join-Path $PSScriptRoot 'msys2-writable-runtime.ps1')
    $hostedPolicy = New-HostedMsys2Policy $runtime $package $Mode
}

function Save-MesonLogs([string]$Source, [string]$Logs) {
    if (!(Test-Path -LiteralPath $Source -PathType Container)) { return }
    foreach ($build in Get-ChildItem -LiteralPath $Source -Directory -Filter '_build*') {
        $log = Join-Path $build.FullName 'meson-logs/testlog.txt'
        if (Test-Path -LiteralPath $log -PathType Leaf) {
            Copy-Item -LiteralPath $log -Destination (Join-Path $Logs "$($build.Name)-testlog.txt")
        }
    }
}

function Invoke-Msys2Diagnostic($Case, [string]$Logs) {
    $state = if ($Mode -eq 'Psec') {
        New-Msys2PsecState $runtime.Root $Case.Name
    } else {
        New-TestWorkDirectory $Case.Name $WorkDirectory
    }
    $bootstrap = @'
echo MSYS2-SHELL-STARTED
set -eu
export MSYSTEM=MSYS PATH=/usr/bin:/usr/bin/core_perl:/opt/bin:/bin
export HOME="$PWD/home" TMPDIR="$PWD/tmp" TMP="$PWD/tmp" TEMP="$PWD/tmp"
export CC=gcc CXX=g++ FC=gfortran
'@
    $target = if ($PolicyComparison) { $Case.Target } else { $Case.Name }
    if ($Case.Probe) {
        if ($Case.Probe -eq 'cd-root') {
            $command = 'cd / && pwd && echo PROBE-PASS'
        } elseif ($Case.Probe -eq 'list-aux') {
            $command = 'ls -la /usr/share/libtool/build-aux && echo PROBE-PASS'
        } elseif ($Case.Probe -eq 'perl') {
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
        if ($WritableRuntime -and $target -eq 'runtime') {
            # Replace the blank second line in the staged copy only. Preserve the
            # upstream shebang, errexit, command text and original line numbers.
            $script = Join-Path $suite 'runtime/symlinks/make-menagerie.sh'
            $lines = [IO.File]::ReadAllLines($script)
            if ($lines[0] -ne '#!/bin/bash -e' -or $lines[1] -ne '') {
                throw 'Unexpected upstream make-menagerie.sh header'
            }
            $lines[1] = 'trap ''printf "make-menagerie.sh line=%s exit=%s wsym=%s dst=%s\n" "$LINENO" "$?" "${wsym-}" "${dst-}" >&2'' ERR'
            [IO.File]::WriteAllText($script, ($lines -join [char]10) + [char]10)
        }
        $command = 'cd ./suite && echo "::group::test: $1" && exec make -C "$PWD" -j "$1"'
        $marker = '(?m)^::group::test: ' + $target + '\r?$'
    }
    $scriptText = $bootstrap.Replace([string][char]13,'') + [char]10 + $command
    $argv = @($runtime.Bash,'--noprofile','--norc','-c',$scriptText,'diagnostic',$target)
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
        $config = @{filesystem=@{readonlyPaths=@($env:SystemRoot,$runtime.Root,$package);
            readwritePaths=@((Split-Path -Parent $state))}}
        if ($WritableRuntime) {
            $config = $hostedPolicy
        } elseif ($PolicyComparison) {
            if ($Case.Policy -in 'loopback','loopback-shm') {
                $config.network = @{ingress=@{hostLoopback='allow'}}
                if ($Case.Policy -eq 'loopback-shm') {
                    $config.filesystem.readwritePaths += Get-Msys2SharedMemoryPath $runtime $state $Logs
                }
            } elseif ($Case.Policy -eq 'enumerate') {
                $parent = Split-Path -Parent $runtime.Root
                $config.processContainer = @{filesystem=@{enumeratePaths=@($parent)}}
            }
        } elseif ($contract -eq '1.1' -and ($Case.Probe -or $target -in 'toolchain','gettext')) {
            $config.network = @{ingress=@{hostLoopback='allow'}}
            if ($env:ABI -eq 'arm64' -and $target -eq 'toolchain') {
                $config.filesystem.readwritePaths += Get-Msys2SharedMemoryPath $runtime $state $Logs
            }
        }
        Write-TestJson $policy $config
        Copy-Item -LiteralPath $policy -Destination $Logs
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
    $Case.ShellStarted = $result.Output -match '(?m)^MSYS2-SHELL-STARTED\r?$'
    Save-TestOutput $result $Logs 'workload'
    if ($target -in 'toolchain','gettext') {
        Save-MesonLogs (Join-Path $suite "$target/meson") $Logs
    }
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
if ($ReleasePreflight -and ($cases.Count -ne $expectedCount -or
    @($cases.Name | Sort-Object -Unique).Count -ne $expectedCount -or
    ($cases.Name -join ' ') -cne $groups -or ($cases | Where-Object Status -ne 'passed'))) {
    throw "Expected all $expectedCount MSYS2 release groups to pass. See $summary"
}
if ($cases | Where-Object Status -notin 'passed','control') {
    throw "MSYS2 diagnostics failed. See $summary"
}
