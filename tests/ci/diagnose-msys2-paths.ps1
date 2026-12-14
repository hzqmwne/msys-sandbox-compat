#requires -Version 5.1
param([Parameter(Mandatory)][string]$PackageDirectory,
      [Parameter(Mandatory)][string]$SuiteDirectory,
      [Parameter(Mandatory)][string]$RuntimeRoot,
      [Parameter(Mandatory)][string]$EvidenceDirectory)
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot '../common.ps1')

$runtime = Get-TestRuntime $RuntimeRoot
$package = (Resolve-Path -LiteralPath $PackageDirectory).Path
$psec = Join-Path $package 'bin/psec-run.exe'
$shim = Join-Path $package 'bin/msys-sandbox-compat-shim.exe'
$evidence = (New-Item -ItemType Directory -Force -Path $EvidenceDirectory).FullName
$summary = Join-Path $evidence 'paths-summary.json'
$cases = foreach ($context in 'host','host-shim','psec-shim','psec-parent-shim') {
    foreach ($task in 'paths','autotools') {
        [pscustomobject]@{
            Name="$context-$task"; Context=$context; Task=$task; Status='not-run'
            ExitCode=$null; ShellStarted=$false; TraceSeen=$false; Detail=''
        }
    }
}

function Invoke-PathComparison($Case, [string]$Logs) {
    $state = New-Msys2PsecState $runtime.Root 'paths'
    $readonlyName = 'paths-ro-' + [guid]::NewGuid().ToString('N')
    $readonly = Join-Path $runtime.Root $readonlyName
    foreach ($dir in $readonly,(Join-Path $state 'writable')) {
        New-Item -ItemType Directory -Path $dir | Out-Null
        [IO.File]::WriteAllText((Join-Path $dir 'fixture.txt'),'directory comparison')
    }
    Copy-Item -LiteralPath (Join-Path $PSScriptRoot 'msys2-paths.sh') -Destination $state
    if ($Case.Task -eq 'autotools') {
        Copy-Item -LiteralPath (Join-Path $SuiteDirectory 'autotools') -Destination $state -Recurse
    }
    $argv = @()
    if ($Case.Context -like 'psec-*') {
        $read = @($env:SystemRoot,$runtime.Root,$package)
        if ($Case.Context -eq 'psec-parent-shim') {
            $parent = Split-Path -Parent $runtime.Root
            if ($env:GITHUB_ACTIONS -ne 'true' -or $env:PATHS_RUNNER -ne 'github-hosted' -or
                $parent -ne 'C:\shim-workload-msys2' -or
                ((Get-Item -LiteralPath $parent -Force).Attributes -band [IO.FileAttributes]::ReparsePoint)) {
                throw "Refusing runtime parent outside the hosted MSYS2 workspace: $parent"
            }
            $read += $parent
        }
        $policy = Join-Path $state 'policy.json'
        Write-TestJson $policy @{filesystem=@{readonlyPaths=$read; readwritePaths=@((Split-Path -Parent $state))}}
        Copy-Item -LiteralPath $policy -Destination $Logs
        $argv += @($psec,"--policy=$policy",'--psec-version=1.1','--log-level=info','--')
    }
    if ($Case.Context -like '*-shim') { $argv += @($shim,'--terminal=inherit','--') }
    $argv += @($runtime.Bash,'--noprofile','--norc','./msys2-paths.sh',$Case.Task,
               $runtime.Root.Replace('\','/'),"/$readonlyName")
    $info = New-TestProcessInfo $argv[0] $argv[1..($argv.Count-1)] $state
    $info.EnvironmentVariables['MSYSTEM'] = 'MSYS'
    $info.EnvironmentVariables['MSYS2_PATH_TYPE'] = 'strict'
    $info.EnvironmentVariables['CHERE_INVOKING'] = '1'
    $info.EnvironmentVariables['TMPDIR'] = (Join-Path $state 'tmp').Replace('\','/')
    $limit = if ($Case.Task -eq 'paths') { 90000 } else { 360000 }
    $result = Invoke-TestProcess $info $limit -CaptureTimeout
    Save-TestOutput $result $Logs 'workload'
    $Case.ExitCode = $result.ExitCode
    $Case.ShellStarted = $result.Output -match '(?m)^MSYS2-SHELL-STARTED\r?$'
    $Case.TraceSeen = $result.Error -match 'TRACE:func_nonemptydir_p:'
    if ($result.TimedOut) { $Case.Status = 'timeout' }
    elseif (!$result.OutputComplete) { $Case.Status = 'output-timeout' }
    elseif ($Case.Context -like 'psec-*' -and !(Test-PsecContractLog $result '1.1')) {
        throw 'Missing native PSEC 1.1 contract'
    } elseif ($result.ExitCode) { $Case.Status = 'failed' }
    elseif (!$Case.ShellStarted -or $result.Output -notmatch "(?im)^$($Case.Task)-COMPLETE\b") {
        throw 'Missing workload marker'
    } elseif ($Case.Task -eq 'autotools' -and !$Case.TraceSeen) {
        throw 'Missing libtoolize function trace'
    } else { $Case.Status = 'passed' }
}

foreach ($case in $cases) {
    $case.Status = 'running'
    Write-TestJson $summary $cases
    try {
        $logs = (New-Item -ItemType Directory -Force -Path (Join-Path $evidence $case.Name)).FullName
        Invoke-PathComparison $case $logs
    } catch {
        $case.Status = 'error'
        $case.Detail = $_.Exception.Message
    }
    Write-TestJson $summary $cases
    Write-Host "$($case.Name) $($case.Status) exit=$($case.ExitCode) $($case.Detail)"
}
if ($cases | Where-Object Status -ne 'passed') { throw "MSYS2 path comparisons failed. See $summary" }
