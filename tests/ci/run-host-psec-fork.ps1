#requires -Version 5.1
param(
    [Parameter(Mandatory)][string]$PackageDirectory,
    [Parameter(Mandatory)][string]$RuntimeRoot,
    [Parameter(Mandatory)][string]$WorkDirectory,
    [Parameter(Mandatory)][string]$EvidenceDirectory,
    [ValidateRange(1,100)][int]$Rounds = 10,
    [ValidateRange(1,100)][int]$ThreadForks = 20,
    [switch]$Placeholder
)
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot '../common.ps1')
$package = (Resolve-Path -LiteralPath $PackageDirectory).Path
$runtime = Get-TestRuntime $RuntimeRoot
$shim = Join-Path $package 'bin/msys-sandbox-compat-shim.exe'
$psec = Join-Path $package 'bin/psec-run.exe'
$perl = Join-Path $runtime.Bin 'perl.exe'
$fixture = Join-Path $PSScriptRoot '../fixtures/fork.pl'
$root = New-TestWorkDirectory 'paired' $WorkDirectory
$hostDir = New-TestWorkDirectory 'host' $root
$psecDir = New-TestWorkDirectory 'psec' $root
New-Item -ItemType Directory -Force $EvidenceDirectory | Out-Null
$evidence = (Resolve-Path -LiteralPath $EvidenceDirectory).Path
Copy-Item -LiteralPath $fixture -Destination $hostDir
Copy-Item -LiteralPath $fixture -Destination $psecDir
$policy = Join-Path $psecDir 'policy.json'
Write-TestJson $policy @{filesystem=@{readonlyPaths=@($env:SystemRoot,$runtime.Root,$package);readwritePaths=@($psecDir)}}
Write-TestJson (Join-Path $evidence 'identity.json') @{
    Host=[Environment]::OSVersion.Version.ToString()
    Architecture=$env:PROCESSOR_ARCHITECTURE
    Files=@(Get-FileHash -LiteralPath @($runtime.Bash,$runtime.Dll,$perl,$shim,$psec,$fixture) | Select-Object Path,Hash)
    RuntimeVersion=(Get-Item -LiteralPath $runtime.Dll).VersionInfo.FileVersion
    Rounds=$Rounds; ThreadForks=$ThreadForks; Placeholder=[bool]$Placeholder
}
$command = 'export PATH=/usr/bin:/bin; exec /usr/bin/perl -e ''$|=1; print "__READY__",chr(10); my $gate = <STDIN>; defined $gate && $gate =~ /^go/ or exit 97; my $result = do "./fork.pl"; die $@ if $@; die $! if !defined $result;'' -- ' + $ThreadForks
$program = @($runtime.Bash,'--noprofile','--norc','-c',$command)
$shimArguments = @($shim,'--terminal=inherit')
if ($Placeholder) { $shimArguments += '--diagnostic-placeholder-handoff' }
$arguments = @("--policy=$policy",'--psec-version=auto','--log-level=info','--') +
    $shimArguments + @('--') + $program
$expected = (1..(14 + $ThreadForks)) -join ','
$rows = @()
for ($round = 1; $round -le $Rounds; $round++) {
    $processes = @()
    try {
        foreach ($side in @('host','psec')) {
            $programPath = if ($side -eq 'host') { $runtime.Bash } else { $psec }
            $argsForSide = if ($side -eq 'host') { $program[1..($program.Count - 1)] } else { $arguments }
            $state = if ($side -eq 'host') { $hostDir } else { $psecDir }
            $info = New-TestProcessInfo $programPath $argsForSide $state
            $info.RedirectStandardInput = $true
            foreach ($name in 'MSYS','CYGWIN','MSYSTEM','PERL5OPT','PERL5LIB','PERLLIB') {
                $null = $info.EnvironmentVariables.Remove($name)
            }
            $info.EnvironmentVariables['PATH'] = $runtime.Bin + ';' + (Join-Path $env:SystemRoot 'System32')
            $info.EnvironmentVariables['TMPDIR'] = (Join-Path $state 'tmp').Replace([char]92,[char]47)
            $process = [Diagnostics.Process]::Start($info)
            $errors = $process.StandardError.ReadToEndAsync()
            $ready = $process.StandardOutput.ReadLineAsync()
            $processes += [pscustomobject]@{Side=$side; Process=$process; Errors=$errors; Ready=$ready}
            if (!$ready.Wait(30000) -or $ready.Result -cne '__READY__') {
                throw "$side did not reach the start barrier in round $round"
            }
        }
        if ($processes[0].Process.HasExited -or $processes[1].Process.HasExited) {
            throw "A process exited before the concurrent workload in round $round"
        }
        foreach ($entry in $processes) {
            $entry | Add-Member -NotePropertyName Output -NotePropertyValue $entry.Process.StandardOutput.ReadToEndAsync()
        }
        foreach ($entry in $processes) {
            $entry.Process.StandardInput.WriteLine('go')
            $entry.Process.StandardInput.Close()
        }
        foreach ($entry in $processes) {
            if (!$entry.Process.WaitForExit(120000)) { throw "$($entry.Side) timed out in round $round" }
            $result = [pscustomobject]@{
                ExitCode=$entry.Process.ExitCode
                Output=$entry.Output.GetAwaiter().GetResult()
                Error=$entry.Errors.GetAwaiter().GetResult()
            }
            Save-TestOutput $result $evidence ('{0}-{1:D3}' -f $entry.Side,$round)
            $numbers = ([regex]::Matches($result.Output, '(?m)^ok (\d+)\b') |
                ForEach-Object { $_.Groups[1].Value }) -join ','
            $tap = $numbers -ceq $expected -and
                $result.Output -match "(?m)^1\.\.$(14 + $ThreadForks)\r?$" -and
                $result.Output -notmatch '(?m)^(not ok\b|Bail out!)' -and
                [regex]::Matches($result.Output, '(?m)^ok \d+ - fork from a secondary POSIX thread works\r?$').Count -eq $ThreadForks
            $diagnostic = $result.Error -match 'child_copy:|dofork|fork:? retry|fork failed|unable to remap|address mismatch|loaded to different address|resource temporarily unavailable|cygheap|child_info_fork::abort|allocation conflict|\[fatal\]'
            $native = $entry.Side -eq 'host' -or $result.Error -match '(?m)^\[PSEC\] native contract=1\.\d+\b'
            $rows += [pscustomobject]@{Round=$round; Side=$entry.Side; ExitCode=$result.ExitCode;
                Tap=$tap; ForkDiagnostic=$diagnostic; NativePsec=$native;
                Passed=($result.ExitCode -eq 0 -and $tap -and !$diagnostic -and $native)}
        }
    } finally {
        foreach ($entry in $processes) {
            if (!$entry.Process.HasExited) { $entry.Process.Kill(); $entry.Process.WaitForExit() }
            $entry.Process.Dispose()
        }
    }
}
$rows | Export-Csv -LiteralPath (Join-Path $evidence 'rounds.csv') -NoTypeInformation
$rows | Format-Table -AutoSize | Out-String | Write-Host
if (@($rows | Where-Object { !$_.Passed }).Count) { throw "Paired fork workload failed; see $evidence" }