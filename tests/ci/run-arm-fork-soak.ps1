#requires -Version 5.1
param(
    [Parameter(Mandatory)][string]$PackageDirectory,
    [Parameter(Mandatory)][string]$CandidateDirectory,
    [Parameter(Mandatory)][string]$NativeBridge,
    [Parameter(Mandatory)][string]$WorkDirectory,
    [Parameter(Mandatory)][string]$EvidenceDirectory,
    [ValidateRange(1,8)][int]$Lanes = 4,
    [ValidateRange(1,150)][int]$Rounds = 48,
    [ValidateRange(1,1000)][int]$ThreadForks = 20,
    [switch]$CompareRaw,
    [ValidatePattern('^[0-9a-f]{40}$')][string]$ExpectedSource = $env:GITHUB_SHA
)
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot '../common.ps1')

$tag = 'v2.56.0.windows.4'
$archiveName = 'PortableGit-2.56.0.4-64-bit.7z.exe'
$archiveHash = 'B1F3E52216E2ED6882D1BEBFD4D3FDF319BEC40D2EDBBF9FD26EC4FD3FCE7ED1'
$perlDllHash = 'CBD01C9781C2D36476DB3A656A40384A16D4B2070095D62D71370135F872BC22'
$package = (Resolve-Path -LiteralPath $PackageDirectory).Path
$work = (Resolve-Path -LiteralPath $WorkDirectory).Path
New-Item -ItemType Directory -Path $EvidenceDirectory | Out-Null
$evidence = (Resolve-Path -LiteralPath $EvidenceDirectory).Path
$fixture = (Resolve-Path -LiteralPath (Join-Path $PSScriptRoot '../fixtures/fork.pl')).Path
$common = (Resolve-Path -LiteralPath (Join-Path $PSScriptRoot '../common.ps1')).Path
$candidate = (Resolve-Path -LiteralPath $CandidateDirectory).Path
$source = (Get-Content -LiteralPath "$candidate/source.txt" -Raw).Trim()
if ($source -cne $ExpectedSource) { throw "Unexpected candidate source $source" }
Copy-Item -LiteralPath "$candidate/source.txt","$candidate/SHA256SUMS.txt","$candidate/agent-sha256.txt" -Destination $evidence

$archive = Join-Path $work $archiveName
Invoke-WebRequest -UseBasicParsing -Uri "https://github.com/git-for-windows/git/releases/download/$tag/$archiveName" -OutFile $archive
if ((Get-FileHash -LiteralPath $archive).Hash -cne $archiveHash) { throw 'PortableGit archive SHA-256 mismatch' }
$git = Join-Path $work 'git'
$sevenZip = (Get-Command 7z.exe -ErrorAction SilentlyContinue).Source
if (!$sevenZip) { $sevenZip = Join-Path $env:ProgramFiles '7-Zip/7z.exe' }
& $sevenZip x -y "-o$git" $archive | Out-Null
if ($LASTEXITCODE) { throw "PortableGit unpack failed: $LASTEXITCODE" }

$runtime = Get-TestRuntime $git
$runtimeBin = Split-Path -Parent $runtime.Bash
$perl = Join-Path $runtimeBin 'perl.exe'
$perlDll = Join-Path $runtimeBin 'msys-perl5_42.dll'
if ((Get-FileHash -LiteralPath $perlDll).Hash -cne $perlDllHash) { throw 'Legacy Perl DLL SHA-256 mismatch' }

$launcher = Join-Path $package 'bin/psec-run.exe'
$shim = Join-Path $package 'bin/msys-sandbox-compat-shim.exe'
$contract = Get-TestPsecContract $launcher $work
$bridge = (Resolve-Path -LiteralPath $NativeBridge).Path
Write-TestJson (Join-Path $evidence 'runtime.json') @{
    Commit=$source; Host=[Environment]::OSVersion.Version.ToString()
    Architecture=$env:PROCESSOR_ARCHITECTURE; RunnerArchitecture=$env:RUNNER_ARCH
    GitTag=$tag; NativePsec=$contract; Lanes=$Lanes; RoundsPerLane=$Rounds; ThreadForks=$threadForks
    CreationReservationRequested='[4,64) GiB'; LoaderHeapWindow='[8,64) GiB'; LoaderHeap='auto'; SerialLoader='auto'; NativeRelay=$true
    Files=@(Get-FileHash -LiteralPath $archive,$runtime.Dll,$runtime.Bash,$perl,$perlDll,$shim,$launcher,$bridge,$fixture |
        Select-Object -Property Path,Hash)
}

if ($CompareRaw) {
    $target = @($runtime.Bash,'--noprofile','--norc','-c','export PATH=/usr/bin:/bin; exec /usr/bin/perl ./fork.pl 1')
    $profiles = [ordered]@{ raw=$target; shim=(@($shim,'--terminal=inherit','--') + $target) }
    $controls = foreach ($name in $profiles.Keys) {
        $state = New-TestWorkDirectory "control-$name" $work
        Copy-Item -LiteralPath $fixture -Destination "$state/fork.pl"
        $policy = Join-Path $state 'policy.json'
        Write-TestJson $policy @{filesystem=@{
            readonlyPaths=@($env:SystemRoot,$package,$runtime.Root)
            readwritePaths=@($state)
        }}
        $arguments = @("--policy=$policy","--psec-version=$contract",'--log-level=info','--') + $profiles[$name]
        $result = Invoke-TestProcess (New-TestProcessInfo $launcher $arguments $state) 30000
        Save-TestOutput $result $evidence "control-$name"
        [pscustomobject]@{
            Mode=$name; ExitCode=$result.ExitCode
            NativePsec=(Test-PsecContractLog $result $contract)
            Passed=($result.ExitCode -eq 0 -and $result.Output -match '(?m)^1\.\.15\r?$' -and
                $result.Output -match '(?m)^ok 15 - fork from a secondary POSIX thread works\r?$' -and
                $result.Output -notmatch '(?m)^(not ok|Bail out!)')
        }
    }
    Write-TestJson (Join-Path $evidence 'control.json') $controls
    $controls | Format-Table -AutoSize | Out-String | Write-Output
    if (@($controls | Where-Object { !$_.NativePsec }).Count -or !(($controls | Where-Object Mode -eq 'shim').Passed)) {
        throw 'The paired legacy Git control did not qualify the shim in native PSEC'
    }
}

$worker = {
    param($Common,$Launcher,$Arguments,$State,$Logs,$RuntimeBin,$Rounds,$ThreadForks,$Contract)
    $ErrorActionPreference = 'Stop'
    . $Common
    $testCount = 14 + $ThreadForks
    $expected = (1..$testCount) -join ','
    $rows = foreach ($round in 1..$Rounds) {
        $info = New-TestProcessInfo $Launcher $Arguments $State
        foreach ($name in 'MSYS','CYGWIN','MSYSTEM','PERL5OPT','PERL5LIB','PERLLIB') {
            $null = $info.EnvironmentVariables.Remove($name)
        }
        $info.EnvironmentVariables['PATH'] = $RuntimeBin + ';' + (Join-Path $env:SystemRoot 'System32')
        $info.EnvironmentVariables['TMPDIR'] = (Join-Path $State 'tmp').Replace('\','/')
        $timer = [Diagnostics.Stopwatch]::StartNew()
        try {
            $result = Invoke-TestProcess $info 120000
        } catch {
            $result = [pscustomobject]@{ExitCode=-1; Output=''; Error=$_.Exception.Message}
        }
        Save-TestOutput $result $Logs ('round-{0:D4}' -f $round)
        $numbers = ([regex]::Matches($result.Output, '(?m)^ok (\d+)\b') |
            ForEach-Object { $_.Groups[1].Value }) -join ','
        $started = $result.Output -match '(?m)^(ok|not ok)\s+\d+\b'
        $tap = $numbers -ceq $expected -and $result.Output -match "(?m)^1\.\.$testCount\r?$" -and
            $result.Output -notmatch '(?m)^(not ok\b|Bail out!)' -and
            [regex]::Matches($result.Output, '(?m)^ok \d+ - fork from a secondary POSIX thread works\r?$').Count -eq $ThreadForks
        $native = (Test-PsecContractLog $result $contract)
        $perlMismatch = $result.Error -match '(?i)\bmsys-perl5_42\.dll:\s+Loaded to different address:'
        $dllMismatch = $result.Error -match '(?i)loaded to different address'
        $startupAv = !$started -and $result.ExitCode -eq -1073741819
        $wincapEvidence = $startupAv -and $result.Error -match '(?i)\bwincap(?:_c)?::|msys-2\.0\.dll\+0x1f554a\b'
        $diagnostic = $result.Error -match 'child_copy:|dofork|fork:? retry|fork failed|unable to remap|address mismatch|loaded to different address|resource temporarily unavailable|cygheap|child_info_fork::abort|(?:dll|fixed) allocation conflict|\[exception\]|\[image-error\]|\[fatal\]'
        [pscustomobject]@{
            Round=$round; ExitCode=$result.ExitCode; TapStarted=$started; TapCompleted=$tap; NativePsec=$native
            StartupAccessViolation=$startupAv; WincapEvidence=$wincapEvidence
            PerlDllMismatch=$perlMismatch; DllMismatch=$dllMismatch; ForkDiagnostic=$diagnostic
            Passed=($result.ExitCode -eq 0 -and $tap -and $native -and !$diagnostic); Milliseconds=$timer.ElapsedMilliseconds
        }
    }
    $rows | Export-Csv -NoTypeInformation -LiteralPath (Join-Path $Logs 'rounds.csv')
}

$pending = @()
try {
    foreach ($lane in 1..$Lanes) {
        $name = 'lane-{0:D2}' -f $lane
        $state = Join-Path $work $name
        $logs = Join-Path $evidence $name
        New-Item -ItemType Directory -Path $state,"$state/tmp","$state/home",$logs | Out-Null
        Copy-Item -LiteralPath $fixture -Destination "$state/fork.pl"
        $policy = Join-Path $state 'policy.json'
        Write-TestJson $policy @{filesystem=@{readonlyPaths=@($env:SystemRoot,$package,$runtime.Root,(Split-Path -Parent $bridge));readwritePaths=@($state)}}
        $arguments = @("--policy=$policy","--psec-version=$contract",'--log-level=info','--',
            $shim,'--terminal=inherit','--',
            $bridge,'--relay','1',$runtime.Bash,'--noprofile','--norc','-c',
            ('export PATH=/usr/bin:/bin; exec /usr/bin/perl ./fork.pl {0}' -f $threadForks))
        if ($lane -eq 1) { Write-TestJson (Join-Path $evidence 'launcher-arguments.json') $arguments }
        $engine = [PowerShell]::Create()
        $null = $engine.AddScript($worker.ToString()).AddArgument($common).AddArgument($launcher)
        $null = $engine.AddArgument($arguments).AddArgument($state).AddArgument($logs)
        $null = $engine.AddArgument($runtimeBin).AddArgument($Rounds).AddArgument($threadForks).AddArgument($contract)
        $pending += [pscustomobject]@{Name=$name; Engine=$engine; Handle=$engine.BeginInvoke()}
    }
    foreach ($lane in $pending) {
        try {
            $null = $lane.Engine.EndInvoke($lane.Handle)
        } catch {
            Write-Host "$($lane.Name): $($_.Exception.Message)"
        }
        foreach ($failure in $lane.Engine.Streams.Error) { Write-Host "$($lane.Name): $failure" }
    }
} finally {
    foreach ($lane in $pending) { $lane.Engine.Dispose() }
}

$rows = @(Get-ChildItem -LiteralPath $evidence -Recurse -Filter 'rounds.csv' |
    ForEach-Object { Import-Csv -LiteralPath $_.FullName })
$checked = $Lanes * $Rounds
$passed = @($rows | Where-Object Passed -eq 'True').Count
$native = @($rows | Where-Object NativePsec -eq 'True').Count
$startup = @($rows | Where-Object StartupAccessViolation -eq 'True').Count
$wincap = @($rows | Where-Object WincapEvidence -eq 'True').Count
$perlMismatches = @($rows | Where-Object PerlDllMismatch -eq 'True').Count
$dllMismatches = @($rows | Where-Object DllMismatch -eq 'True').Count
$summary = "$passed/$checked clean rounds, $native native PSEC, $startup pre-TAP AVs ($wincap with wincap evidence), $perlMismatches Perl DLL mismatches ($dllMismatches DLL mismatches overall)"
$summary | Set-Content -LiteralPath (Join-Path $evidence 'summary.txt') -Encoding ascii
Write-Host $summary
if ($rows.Count -ne $checked -or $passed -ne $checked) { throw 'Legacy fork soak had incomplete or failed rounds' }
