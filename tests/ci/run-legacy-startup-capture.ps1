#requires -Version 5.1
param(
    [Parameter(Mandatory)][string]$PackageDirectory,
    [Parameter(Mandatory)][string]$RuntimeRoot,
    [Parameter(Mandatory)][string]$NativeBridge,
    [Parameter(Mandatory)][string]$Recorder,
    [Parameter(Mandatory)][string]$WorkDirectory,
    [Parameter(Mandatory)][string]$EvidenceDirectory,
    [ValidateRange(1,100)][int]$Rounds = 24,
    [ValidateRange(1,4)][int]$Lanes = 1,
    [switch]$RawOnly
)

$ErrorActionPreference = 'Stop'
if ($Lanes -gt 1) {
    $lanesRunning = @()
    try {
        foreach ($lane in 1..$Lanes) {
            $arguments = @{}
            foreach ($key in $PSBoundParameters.Keys) {
                if ($key -ne 'Lanes') { $arguments[$key] = $PSBoundParameters[$key] }
            }
            foreach ($key in 'PackageDirectory','RuntimeRoot','NativeBridge','Recorder','WorkDirectory','EvidenceDirectory') {
                $arguments[$key] = [IO.Path]::GetFullPath($arguments[$key])
            }
            $arguments['EvidenceDirectory'] = Join-Path $arguments['EvidenceDirectory'] ('lane-{0:D2}' -f $lane)
            $engine = [PowerShell]::Create()
            $null = $engine.AddCommand($PSCommandPath).AddParameters($arguments)
            $lanesRunning += [pscustomobject]@{Engine=$engine; Pending=$engine.BeginInvoke()}
        }
        foreach ($lane in $lanesRunning) {
            $lane.Engine.EndInvoke($lane.Pending) | ForEach-Object { Write-Host $_ }
        }
    } finally {
        foreach ($lane in $lanesRunning) { $lane.Engine.Dispose() }
    }
    return
}
. (Join-Path $PSScriptRoot '../common.ps1')

$package = (Resolve-Path -LiteralPath $PackageDirectory).Path
$runtime = Get-TestRuntime $RuntimeRoot
$bridge = (Resolve-Path -LiteralPath $NativeBridge).Path
$recorder = (Resolve-Path -LiteralPath $Recorder).Path
$debugBridge = Join-Path (Split-Path -Parent $recorder) 'native-bridge.exe'
$launcher = Join-Path $package 'bin/psec-run.exe'
$shim = Join-Path $package 'bin/msys-sandbox-compat-shim.exe'
$fixture = Join-Path $PSScriptRoot '../fixtures/fork.pl'

$state = New-TestWorkDirectory 'capture' $WorkDirectory
New-Item -ItemType Directory -Force $EvidenceDirectory | Out-Null
$evidence = (Resolve-Path -LiteralPath $EvidenceDirectory).Path
Copy-Item -LiteralPath $fixture -Destination $state
$policy = Join-Path $state 'policy.json'
Write-TestJson $policy @{filesystem=@{
    readonlyPaths=@($env:SystemRoot,$runtime.Root,$package,(Split-Path -Parent $bridge),(Split-Path -Parent $recorder))
    readwritePaths=@($state)
}}
Write-TestJson (Join-Path $evidence 'identity.json') @{
    Host=[Environment]::OSVersion.Version.ToString()
    Architecture=$env:PROCESSOR_ARCHITECTURE
    Files=@(Get-FileHash -LiteralPath @($launcher,$shim,$runtime.Dll,$runtime.Bash,
        (Join-Path $runtime.Bin 'perl.exe'),$bridge,$debugBridge,$recorder,$fixture) | Select-Object Path,Hash)
}

$psec = @("--policy=$policy",'--psec-version=auto','--log-level=info','--')
$program = @($runtime.Bash,'--noprofile','--norc','-c',
    'export PATH=/usr/bin:/bin; exec /usr/bin/perl ./fork.pl 20')

$started = Get-Date
foreach ($round in 1..$Rounds) {
    $mode = 'debug-placeholder'
    if ($RawOnly -or $round -eq 2) { $mode = 'debug-raw' }
    elseif ($round % 6 -eq 0) { $mode = 'plain-placeholder' }
    elseif ($round % 8 -eq 0) { $mode = 'debug-three' }
    $label = '{0:D2}-{1}' -f $round,$mode
    $capture = Join-Path $state "$label.debug.txt"
    $trace = Join-Path $state "$label.shim.txt"
    $activeBridge = if ($mode -like 'debug-*') { $debugBridge } else { $bridge }
    $target = @('--',$activeBridge,'--relay','1') + $program
    $child = @($activeBridge,'1') + $program
    if ($mode -ne 'debug-raw') {
        $handoff = if ($mode -eq 'debug-three') { '--diagnostic-three-window-handoff' }
            else { '--diagnostic-placeholder-handoff' }
        $settings = @()
        if ($round -eq 5 -or $round -eq 17) {
            $settings = @('--log-level=trace',"--log-file=$trace")
        }
        $child = @($shim,'--terminal=inherit','--native-relay=on',$handoff) + $settings + $target
    }
    if ($mode -like 'debug-*') { $child = @($recorder,$capture) + $child }
    $info = New-TestProcessInfo $launcher ($psec + $child) $state
    foreach ($name in 'MSYS','CYGWIN','MSYSTEM','PERL5OPT','PERL5LIB','PERLLIB') {
        $null = $info.EnvironmentVariables.Remove($name)
    }
    $info.EnvironmentVariables['PATH'] = $runtime.Bin + ';' + (Join-Path $env:SystemRoot 'System32')
    $info.EnvironmentVariables['TMPDIR'] = (Join-Path $state 'tmp').Replace('\','/')
    $timer = [Diagnostics.Stopwatch]::StartNew()
    try { $result = Invoke-TestProcess $info 110000 }
    catch { $result = [pscustomobject]@{ExitCode=-1; Output=''; Error=$_.Exception.Message} }
    Save-TestOutput $result $evidence $label
    $debugLog = ''
    if (Test-Path -LiteralPath $capture -PathType Leaf) {
        Copy-Item -LiteralPath $capture -Destination $evidence
        $debugLog = [string](Get-Content -LiteralPath $capture -Raw)
    }
    if (Test-Path -LiteralPath $trace -PathType Leaf) { Copy-Item -LiteralPath $trace -Destination $evidence }
    $row = [pscustomobject]@{
        Round=$round; Mode=$mode; ExitCode=('0x{0:X8}' -f [int]$result.ExitCode)
        NativePsec=($result.Error -match '(?m)^\[PSEC\] native contract=1\.\d+\b')
        TapCount=[regex]::Matches($result.Output,'(?m)^ok \d+\b').Count
        Processes=[regex]::Matches($debugLog,'(?m)^PROCESS ').Count
        FirstChance=[regex]::Matches($debugLog,'(?m)^FAULT .* first=1 ').Count
        Unhandled=[regex]::Matches($debugLog,'(?m)^FAULT .* first=0 ').Count
        Milliseconds=$timer.ElapsedMilliseconds
    }
    $row | Export-Csv -LiteralPath (Join-Path $evidence 'rounds.csv') -NoTypeInformation -Append
    Write-Host "$label exit=$($row.ExitCode) tap=$($row.TapCount) first=$($row.FirstChance) unhandled=$($row.Unhandled)"
}

$events = @(Get-WinEvent -FilterHashtable @{LogName='Application'; ProviderName='Application Error';
    Id=1000; StartTime=$started} -ErrorAction SilentlyContinue | Where-Object {
    $_.Message -match '(?i)(bash\.exe|msys-2\.0\.dll|perl\.exe|native-bridge\.exe)'
} | ForEach-Object { $_.ToXml() })
Write-TestJson (Join-Path $evidence 'application-faults.json') $events
