#requires -Version 5.1
param(
    [Parameter(Mandatory)][string]$PackageDirectory,
    [Parameter(Mandatory)][string]$RuntimeRoot,
    [Parameter(Mandatory)][string]$WorkDirectory,
    [Parameter(Mandatory)][string]$EvidenceDirectory,
    [ValidateRange(1,8)][int]$Lanes = 4,
    [ValidateRange(1,150)][int]$Rounds = 150,
    [ValidateRange(1,100)][int]$ThreadForks = 20,
    [ValidateSet('alloc','split','three','whole','placeholder','plain','raw')][string[]]$Variants = @('split','three','placeholder'),
    [string]$NativeBridge,
    [switch]$TraceSample,
    [switch]$TraceEveryRound
)
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot '../common.ps1')
$package = (Resolve-Path -LiteralPath $PackageDirectory).Path
$runtime = Get-TestRuntime $RuntimeRoot
$perl = Join-Path $runtime.Bin 'perl.exe'
if (!(Test-Path -LiteralPath $perl -PathType Leaf)) { throw "Perl missing from $RuntimeRoot" }
$launcher = Join-Path $package 'bin/psec-run.exe'
$shim = Join-Path $package 'bin/msys-sandbox-compat-shim.exe'
New-Item -ItemType Directory -Force $EvidenceDirectory | Out-Null
$evidence = (Resolve-Path -LiteralPath $EvidenceDirectory).Path
$common = (Resolve-Path -LiteralPath (Join-Path $PSScriptRoot '../common.ps1')).Path
$fixture = Join-Path $PSScriptRoot '../fixtures/fork.pl'
$files = @($launcher,$shim,$runtime.Dll,$perl,$fixture)
$images = @($runtime.Dll,$runtime.Bash,$perl)
$images += @(Get-ChildItem -LiteralPath $runtime.Bin -File | Where-Object Name -Match '^(msys-|cyg)perl.*\.dll$' |
    Select-Object -ExpandProperty FullName)
$pe = foreach ($path in $images) {
    $data = [IO.File]::ReadAllBytes($path)
    $header = [BitConverter]::ToInt32($data, 0x3c)
    $characteristics = [BitConverter]::ToUInt16($data, $header + 94)
    @{
        Path=$path; DynamicBase=[bool]($characteristics -band 0x40)
        ImageBase=('0x{0:x}' -f [BitConverter]::ToUInt64($data, $header + 48))
        Version=(Get-Item -LiteralPath $path).VersionInfo.FileVersion
    }
}
Write-TestJson (Join-Path $evidence 'runtime.json') @{
    Files=@(Get-FileHash -LiteralPath $files | Select-Object Path,Hash); Images=@($pe); Variants=$Variants
    Host=[Environment]::OSVersion.Version.ToString(); Lanes=$Lanes; RoundsPerLane=$Rounds; ThreadForks=$ThreadForks
}
if ($NativeBridge) { $NativeBridge = (Resolve-Path -LiteralPath $NativeBridge).Path }
$readonly = @($env:SystemRoot,$runtime.Root,$package)
if ($NativeBridge) { $readonly += Split-Path -Parent $NativeBridge }
$lanesRunning = @()
try {
    foreach ($lane in 1..$Lanes) {
        $name = 'lane-{0:D2}' -f $lane
        $state = New-TestWorkDirectory $name $WorkDirectory
        $logs = Join-Path $evidence $name
        New-Item -ItemType Directory -Force $logs | Out-Null
        Copy-Item -LiteralPath $fixture -Destination $state
        $policy = Join-Path $state 'policy.json'
        Write-TestJson $policy @{filesystem=@{
            readonlyPaths=$readonly
            readwritePaths=@($state)
        }}
        $psec = @("--policy=$policy",'--psec-version=auto','--log-level=info','--')
        $prefix = @($shim,'--terminal=inherit')
        $target = @('--')
        $raw = @()
        if ($NativeBridge) {
            $prefix += '--native-relay=on'
            $target += @($NativeBridge,'--relay','1')
            $raw += @($NativeBridge,'1')
        }
        $program = @($runtime.Bash,'--noprofile','--norc','-c',
            ('export PATH=/usr/bin:/bin; exec /usr/bin/perl ./fork.pl {0}' -f $ThreadForks))
        $target += $program
        $raw += $program
        $worker = {
            param($CommonScript,$Launcher,$Psec,$Prefix,$Target,$Raw,$State,$Logs,$RuntimeBin,$Rounds,$Lane,
                  $ThreadForks,$Variants,$TraceSample,$TraceEveryRound)
            $ErrorActionPreference = 'Stop'
            . $CommonScript
            $testCount = 14 + $ThreadForks
            $expected = (1..$testCount) -join ','
            $options = @{
                alloc='--diagnostic-fixed-alloc-handoff'
                split='--diagnostic-split-heap-handoff'
                three='--diagnostic-three-window-handoff'
                whole='--diagnostic-whole-window-handoff'
                placeholder='--diagnostic-placeholder-handoff'
                plain=@()
            }
            function Invoke-SoakRound([string]$Variant, [string]$Log) {
                $arguments = $Psec + $Raw
                if ($Variant -ne 'raw') {
                    $settings = @()
                    if ($Log -or $TraceEveryRound) {
                        $settings += '--log-level=trace'
                        if ($Log) { $settings += "--log-file=$Log" }
                    }
                    $arguments = $Psec + $Prefix + $options[$Variant] + $settings + $Target
                }
                $info = New-TestProcessInfo $Launcher $arguments $State
                foreach ($name in 'MSYS','CYGWIN','MSYSTEM','PERL5OPT','PERL5LIB','PERLLIB') {
                    $null = $info.EnvironmentVariables.Remove($name)
                }
                $info.EnvironmentVariables['PATH'] = $RuntimeBin + ';' + (Join-Path $env:SystemRoot 'System32')
                $info.EnvironmentVariables['TMPDIR'] = (Join-Path $State 'tmp').Replace('\','/')
                try { Invoke-TestProcess $info 120000 -CaptureTimeoutOutput }
                catch { [pscustomobject]@{ExitCode=-1; Output=''; Error=$_.Exception.Message} }
            }
            $results = foreach ($round in 1..$Rounds) {
                $variant = $Variants[($Lane + $round) % $Variants.Count]
                $timer = [Diagnostics.Stopwatch]::StartNew()
                $roundTrace = if ($TraceEveryRound -and $variant -ne 'raw') {
                    Join-Path $State ('{0}-{1:D4}.shim.txt' -f $variant,$round)
                } else { $null }
                $result = Invoke-SoakRound $variant $roundTrace
                Save-TestOutput $result $Logs ('{0}-{1:D4}' -f $variant,$round)
                if ($roundTrace -and (Test-Path -LiteralPath $roundTrace)) {
                    Copy-Item -LiteralPath $roundTrace -Destination $Logs
                }
                $numbers = ([regex]::Matches($result.Output, '(?m)^ok (\d+)\b') |
                    ForEach-Object { $_.Groups[1].Value }) -join ','
                $tap = $numbers -ceq $expected -and
                    $result.Output -match "(?m)^1\.\.$testCount\r?$" -and
                    $result.Output -notmatch '(?m)^(not ok\b|Bail out!)' -and
                    [regex]::Matches($result.Output, '(?m)^ok \d+ - fork from a secondary POSIX thread works\r?$').Count -eq $ThreadForks
                $native = $result.Error -match '(?m)^\[PSEC\] native contract=1\.\d+\b'
                $diagnostic = $result.Error -match 'child_copy:|dofork|fork:? retry|fork failed|unable to remap|address mismatch|loaded to different address|resource temporarily unavailable|cygheap|child_info_fork::abort|(?:dll|fixed) allocation conflict|\[exception\]|\[image-error\]|\[fatal\]'
                [pscustomobject]@{Round=$round; Variant=$variant; ExitCode=$result.ExitCode; Tap=$tap; NativePsec=$native;
                    ForkDiagnostic=$diagnostic; Passed=($result.ExitCode -eq 0 -and $tap -and $native -and !$diagnostic);
                    Milliseconds=$timer.ElapsedMilliseconds}
            }
            $results | Export-Csv -NoTypeInformation -LiteralPath (Join-Path $Logs 'rounds.csv')
            $passed = @($results | Where-Object Passed).Count
            $recoveries = @($results | Where-Object { $_.ExitCode -eq 0 -and $_.Tap -and $_.NativePsec -and $_.ForkDiagnostic }).Count
            Write-Output "$(Split-Path $Logs -Leaf) passed=$passed/$Rounds recovered-with-diagnostics=$recoveries"
            if ($TraceSample -and $Lane -eq 1) {
                foreach ($variant in $Variants | Where-Object { $_ -ne 'raw' }) {
                    $trace = Join-Path $State "$variant-shim.log"
                    $result = Invoke-SoakRound $variant $trace
                    Save-TestOutput $result $Logs "$variant-trace"
                    if (Test-Path -LiteralPath $trace) { Copy-Item -LiteralPath $trace -Destination $Logs }
                }
            }
            if ($passed -ne $Rounds) { throw "Fork soak failed; see $Logs" }
        }
        $engine = [PowerShell]::Create()
        $null = $engine.AddScript($worker.ToString()).AddArgument($common).AddArgument($launcher)
        $null = $engine.AddArgument($psec).AddArgument($prefix).AddArgument($target).AddArgument($raw)
        $null = $engine.AddArgument($state).AddArgument($logs).AddArgument($runtime.Bin).AddArgument($Rounds)
        $null = $engine.AddArgument($lane).AddArgument($ThreadForks).AddArgument($Variants).AddArgument([bool]$TraceSample)
        $null = $engine.AddArgument([bool]$TraceEveryRound)
        $lanesRunning += [pscustomobject]@{Name=$name; Engine=$engine; Pending=$engine.BeginInvoke()}
    }
    $failed = foreach ($lane in $lanesRunning) {
        try {
            $lane.Engine.EndInvoke($lane.Pending) | ForEach-Object { Write-Host $_ }
        } catch {
            Write-Host ($_ | Out-String)
        }
        if ($lane.Engine.HadErrors) { $lane.Name }
    }
    if ($failed) { throw "Failed fork soak lanes: $($failed -join ', ')" }
} finally {
    foreach ($lane in $lanesRunning) { $lane.Engine.Dispose() }
}
