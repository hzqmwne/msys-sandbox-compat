#requires -Version 5.1
param([Parameter(Mandatory)][string]$PackageDirectory,
      [Parameter(Mandatory)][string]$NativeProbe,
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
function New-PathCase([string]$Context, [string]$Task) {
    [pscustomobject]@{
        Name="$Context-$Task"; Context=$Context; Task=$Task; Status='not-run'
        ExitCode=$null; ShellStarted=$false; TraceSeen=$false; Detail=''
    }
}

$cases = @(
    foreach ($context in 'host','host-shim','psec-shim','psec-parent-shim') {
        foreach ($task in 'paths','autotools') {
            New-PathCase $context $task
            if ($context -eq 'psec-shim' -and $task -eq 'paths') {
                New-PathCase 'psec-fixture-shim' 'paths'
            }
        }
    }
    # No subsequent case may depend on the installed build-aux files.
    New-PathCase 'psec-aux-shim' 'autotools'
)
$pair = @{}

function Get-HostedBuildAux([string]$State, [string]$Logs) {
    $parent = 'C:\shim-workload-msys2'
    $root = Join-Path $parent 'msys64'
    if ($env:GITHUB_ACTIONS -ne 'true' -or $env:PATHS_RUNNER -ne 'github-hosted' -or
        $runtime.Root -ne $root) {
        throw 'The build-aux write comparison requires the hosted MSYS2 installation'
    }
    $path = $parent
    foreach ($component in '','msys64','usr','share','libtool','build-aux') {
        if ($component) { $path = Join-Path $path $component }
        $item = Get-Item -LiteralPath $path -Force
        if (!$item.PSIsContainer -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
            throw "Unsafe build-aux path component: $path"
        }
    }
    $cygpath = Join-Path $runtime.Bin 'cygpath.exe'
    $info = New-TestProcessInfo $cygpath @('-aw','/usr/share/libtool/build-aux') $State
    $mapping = Invoke-TestProcess $info 30000 -CaptureTimeout
    Save-TestOutput $mapping $Logs 'cygpath'
    if ($mapping.TimedOut -or !$mapping.OutputComplete -or $mapping.ExitCode -or
        $mapping.Output.Trim() -ne $path) {
        throw "Cannot verify build-aux mapping to $path"
    }
    return $path
}

function Invoke-PathComparison($Case, [string]$Logs) {
    if ($Case.Context -eq 'psec-fixture-shim') {
        if (!$pair.State) { throw 'Missing baseline fixture' }
        $state = $pair.State
        $readonlyName = $pair.Name
    } else {
        $state = New-Msys2PsecState $runtime.Root 'paths'
        $readonlyName = 'paths-ro-' + [guid]::NewGuid().ToString('N')
        foreach ($dir in (Join-Path $runtime.Root $readonlyName),(Join-Path $state 'writable')) {
            New-Item -ItemType Directory -Path $dir | Out-Null
            [IO.File]::WriteAllText((Join-Path $dir 'fixture.txt'),'directory comparison')
        }
        Copy-Item -LiteralPath (Join-Path $PSScriptRoot 'msys2-paths.sh') -Destination $state
        if ($Case.Task -eq 'autotools') {
            Copy-Item -LiteralPath (Join-Path $SuiteDirectory 'autotools') -Destination $state -Recurse
        } elseif ($Case.Context -eq 'psec-shim') {
            Copy-Item -LiteralPath $NativeProbe -Destination (Join-Path $state 'native-probe.exe')
            $pair.State = $state
            $pair.Name = $readonlyName
        }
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
        $write = @((Split-Path -Parent $state))
        if ($Case.Context -eq 'psec-fixture-shim') {
            $fixture = Get-Item -LiteralPath (Join-Path $runtime.Root $readonlyName) -Force
            if (!$fixture.PSIsContainer -or ($fixture.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
                throw 'Unsafe baseline fixture'
            }
            $write += $fixture.FullName
        } elseif ($Case.Context -eq 'psec-aux-shim') {
            $write += Get-HostedBuildAux $state $Logs
        }
        $policy = Join-Path $state 'policy.json'
        Write-TestJson $policy @{filesystem=@{readonlyPaths=$read; readwritePaths=$write}}
        Copy-Item -LiteralPath $policy -Destination $Logs
        $argv += @($psec,"--policy=$policy",'--psec-version=1.1','--log-level=info','--')
    }
    if ($Case.Task -eq 'paths' -and $Case.Context -in 'psec-shim','psec-fixture-shim') {
        $target = Join-Path $runtime.Root $readonlyName
        foreach ($variant in 'raw','shim') {
            $argsForProbe = @($argv[1..($argv.Count-1)])
            if ($variant -eq 'shim') { $argsForProbe += @($shim,'--terminal=inherit','--') }
            $argsForProbe += @((Join-Path $state 'native-probe.exe'),'--directory-access',$target)
            try {
                $native = Invoke-TestProcess (New-TestProcessInfo $psec $argsForProbe $state) 30000 -CaptureTimeout
                Save-TestOutput $native $Logs "native-$variant"
                $observed = !$native.TimedOut -and $native.OutputComplete -and
                    (Test-PsecContractLog $native '1.1') -and
                    $native.Output -match 'FILE_TRAVERSE error=(\d+) SetCurrentDirectoryW error=(\d+)'
                $record = [ordered]@{Path=$target; ExitCode=$native.ExitCode; Observed=$observed;
                    TimedOut=$native.TimedOut; OutputComplete=$native.OutputComplete}
                if ($observed) {
                    $record.TraverseError = [int]$Matches[1]
                    $record.ChangeError = [int]$Matches[2]
                } else { $Case.Detail += "Missing native $variant observations. " }
                Write-TestJson (Join-Path $Logs "native-$variant.json") $record
            } catch { $Case.Detail += "Native $variant failed: $($_.Exception.Message) " }
        }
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
    } elseif ($Case.Detail) { $Case.Status = 'error' }
    elseif ($result.ExitCode) { $Case.Status = 'failed' }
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
