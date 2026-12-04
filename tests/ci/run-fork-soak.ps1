#requires -Version 5.1
param(
    [Parameter(Mandatory)][string]$PackageDirectory,
    [Parameter(Mandatory)][string]$RuntimeRoot,
    [Parameter(Mandatory)][string]$WorkDirectory,
    [Parameter(Mandatory)][string]$EvidenceDirectory,
    [ValidateRange(1,8)][int]$Lanes = 4,
    [ValidateRange(1,100)][int]$Rounds = 100,
    [ValidateRange(1,100)][int]$ThreadForks = 20,
    [string]$NativeBridge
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
Write-TestJson (Join-Path $evidence 'runtime.json') @{
    Files=@(Get-FileHash -LiteralPath $files | Select-Object Path,Hash)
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
        $prefix = @("--policy=$policy",'--psec-version=auto','--log-level=info','--',
            $shim,'--terminal=inherit')
        $target = @('--')
        if ($NativeBridge) {
            $prefix += '--native-relay=on'
            $target += @($NativeBridge,'--relay','1')
        }
        $target += @($runtime.Bash,'--noprofile','--norc','-c',
            ('export PATH=/usr/bin:/bin; exec /usr/bin/perl ./fork.pl {0}' -f $ThreadForks))
        $worker = {
            param($CommonScript,$Launcher,$Prefix,$Target,$State,$Logs,$RuntimeBin,$Rounds,$Lane,$ThreadForks)
            $ErrorActionPreference = 'Stop'
            . $CommonScript
            $testCount = 14 + $ThreadForks
            $expected = (1..$testCount) -join ','
            $tests = @('dllentry','alloc')
            $options = @{dllentry='--diagnostic-dllentry-handoff'; alloc='--diagnostic-fixed-alloc-handoff'}
            $results = foreach ($round in 1..$Rounds) {
                $variant = $tests[($Lane + $round) % $tests.Count]
                $arguments = $Prefix + $options[$variant] + $Target
                $info = New-TestProcessInfo $Launcher $arguments $State
                foreach ($name in 'MSYS','CYGWIN','MSYSTEM','PERL5OPT','PERL5LIB','PERLLIB') {
                    $null = $info.EnvironmentVariables.Remove($name)
                }
                $info.EnvironmentVariables['PATH'] = $RuntimeBin + ';' + (Join-Path $env:SystemRoot 'System32')
                $info.EnvironmentVariables['TMPDIR'] = (Join-Path $State 'tmp').Replace('\','/')
                $timer = [Diagnostics.Stopwatch]::StartNew()
                try { $result = Invoke-TestProcess $info 120000 }
                catch { $result = [pscustomobject]@{ExitCode=-1; Output=''; Error=$_.Exception.Message} }
                Save-TestOutput $result $Logs ('{0}-{1:D4}' -f $variant,$round)
                $numbers = ([regex]::Matches($result.Output, '(?m)^ok (\d+)\b') |
                    ForEach-Object { $_.Groups[1].Value }) -join ','
                $tap = $numbers -ceq $expected -and
                    $result.Output -match "(?m)^1\.\.$testCount\r?$" -and
                    $result.Output -notmatch '(?m)^(not ok\b|Bail out!)' -and
                    [regex]::Matches($result.Output, '(?m)^ok \d+ - fork from a secondary POSIX thread works\r?$').Count -eq $ThreadForks
                $native = $result.Error -match '(?m)^\[PSEC\] native contract=1\.\d+\b'
                $diagnostic = $result.Error -match 'child_copy:|dofork|fork:? retry|fork failed|unable to remap|address mismatch|loaded to different address|resource temporarily unavailable|cygheap|child_info_fork::abort|dll allocation conflict|\[exception\]|\[image-error\]|\[fatal\]'
                [pscustomobject]@{Round=$round; Variant=$variant; ExitCode=$result.ExitCode; Tap=$tap; NativePsec=$native;
                    ForkDiagnostic=$diagnostic; Passed=($result.ExitCode -eq 0 -and $tap -and $native -and !$diagnostic);
                    Milliseconds=$timer.ElapsedMilliseconds}
            }
            $results | Export-Csv -NoTypeInformation -LiteralPath (Join-Path $Logs 'rounds.csv')
            $passed = @($results | Where-Object Passed).Count
            $recoveries = @($results | Where-Object { $_.ExitCode -eq 0 -and $_.Tap -and $_.NativePsec -and $_.ForkDiagnostic }).Count
            Write-Output "$(Split-Path $Logs -Leaf) passed=$passed/$Rounds recovered-with-diagnostics=$recoveries"
            if ($passed -ne $Rounds) { throw "Fork soak failed; see $Logs" }
        }
        $engine = [PowerShell]::Create()
        $null = $engine.AddScript($worker.ToString()).AddArgument($common).AddArgument($launcher)
        $null = $engine.AddArgument($prefix).AddArgument($target).AddArgument($state).AddArgument($logs)
        $null = $engine.AddArgument($runtime.Bin).AddArgument($Rounds).AddArgument($lane).AddArgument($ThreadForks)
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
