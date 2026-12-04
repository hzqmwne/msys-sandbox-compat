#requires -Version 5.1
param(
    [Parameter(Mandatory)][string]$Root,
    [Parameter(Mandatory)][ValidateSet('x64','arm64')][string]$HostArchitecture,
    [Parameter(Mandatory)][string]$Msys2Root,
    [Parameter(Mandatory)][string]$EvidenceDirectory,
    [ValidateSet('All','Psec','AppContainer','RestrictedToken','Bare')][string]$Environment = 'All',
    [ValidateSet('All','GitBash','MSYS2','Cygwin')][string]$Runtime = 'All',
    [string]$GitRoot,
    [string]$CygwinRoot,
    [switch]$Expanded
)
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot '../common.ps1')

$tests = Split-Path $PSScriptRoot -Parent
$Root = (Resolve-Path -LiteralPath $Root).Path
New-Item -ItemType Directory -Force $EvidenceDirectory | Out-Null
$evidence = (Resolve-Path -LiteralPath $EvidenceDirectory).Path
$package = Join-Path $Root "packages/$HostArchitecture"
$version = Get-Content -LiteralPath (Join-Path $Root 'candidates/version.txt') -Raw
$binaries = Join-Path $Root "fixtures/$HostArchitecture/bin"
$fixtures = Get-TestFixtureDirectory $binaries
New-Item -ItemType Directory -Force $binaries | Out-Null
$launcher = Join-Path $package 'bin/psec-run.exe'
$bridge = Join-Path $fixtures 'native-bridge.exe'
$work = Join-Path $Root 'work'
$shim = Join-Path $package 'bin/msys-sandbox-compat-shim.exe'
$runtimes = [ordered]@{GitBash=(Join-Path $Root 'runtimes/git'); MSYS2=$Msys2Root;
    Cygwin=(Join-Path $Root 'runtimes/cygwin')}
if ($GitRoot) { $runtimes.GitBash = $GitRoot }
if ($CygwinRoot) { $runtimes.Cygwin = $CygwinRoot }
$environments = @('Psec','AppContainer','RestrictedToken','Bare') | Where-Object { $Environment -in 'All',$_ }
$failures = [Collections.Generic.List[string]]::new()
$results = [Collections.Generic.List[object]]::new()

function Add-MatrixResult([string]$Name, [string]$Status, [double]$Seconds) {
    $results.Add([pscustomobject]@{Case=$Name; Result=$Status; Seconds=[math]::Round($Seconds,1)})
}

function Invoke-MatrixCase([string]$Name, [scriptblock]$Body) {
    Write-Output "::group::$Name"
    $timer = [Diagnostics.Stopwatch]::StartNew()
    try {
        & $Body
        Add-MatrixResult $Name 'passed' $timer.Elapsed.TotalSeconds
    } catch {
        $failures.Add($Name)
        Add-MatrixResult $Name 'failed' $timer.Elapsed.TotalSeconds
        Write-Output ($_ | Out-String)
    } finally {
        Write-Output '::endgroup::'
    }
}

$packageArguments = @{PackageDirectory=$package; Version=$version; WorkDirectory=$work; RuntimeOnly=$true}
Invoke-MatrixCase "$HostArchitecture package" { & (Join-Path $tests 'release.ps1') @packageArguments -PackageOnly }
if ($HostArchitecture -eq 'arm64') {
    Invoke-MatrixCase 'x64 package on Windows Arm' {
        & (Join-Path $tests 'release.ps1') -PackageDirectory (Join-Path $Root 'packages/x64') `
            -Version $version -WorkDirectory $work -RuntimeOnly -PackageOnly
    }
}

$psecAvailable = $false
if ($environments -contains 'Psec') {
    $probe = Join-Path $fixtures 'native-probe.exe'
    $state = New-TestWorkDirectory 'psec-capability' $work
    $allowed = Join-Path $state 'allowed.txt'
    $denied = Join-Path $state 'denied.txt'
    [IO.File]::WriteAllText($allowed, 'allowed')
    [IO.File]::WriteAllText($denied, 'denied')
    $policy = Join-Path $state 'policy.json'
    Write-TestJson $policy @{filesystem=@{
        readonlyPaths=@($env:SystemRoot,$package,$fixtures); readwritePaths=@($state); deniedPaths=@($denied)
    }}
    try {
        $info = New-TestProcessInfo $launcher (@("--policy=$policy",'--psec-version=auto','--log-level=info',
            '--',$probe,'--file-access',$allowed,$denied)) $state
        $result = Invoke-TestProcess $info 30000
        Save-TestOutput $result $evidence 'native-psec-capability'
        if ($result.ExitCode -eq 37 -and $result.Output -match 'allowed-read-error=0 denied-read-error=5' -and
            $result.Error -match '\[PSEC\] native contract=(1\.\d+)\b') {
            $psecAvailable = $true
            Add-MatrixResult "Native PSEC ($($Matches[1]))" 'passed' 0
        } elseif ($HostArchitecture -eq 'x64' -and $result.ExitCode -eq 1 -and $result.Error -match
            'load processmodel\.dll: Win32 126\b|native PSEC exports required|requested PSEC contract is unavailable|PSEC fs_deny unavailable') {
            Add-MatrixResult 'Native PSEC' 'host capability unavailable' 0
        } else {
            throw ($result | Out-String)
        }
    } catch {
        Write-Output ($_ | Out-String)
        $failures.Add('Native PSEC')
        Add-MatrixResult 'Native PSEC' 'failed' 0
    }
}

foreach ($name in $runtimes.Keys | Where-Object { $Runtime -in 'All',$_ }) {
    $runtimeRoot = $runtimes[$name]
    $installation = Get-TestRuntime $runtimeRoot
    $hash = (Get-FileHash -LiteralPath $installation.Dll).Hash
    Write-Output "$name DLL $($installation.Dll) ($hash)"
    Write-TestJson (Join-Path $evidence "$name-runtime.json") @{
        Dll=$installation.Dll; Sha256=$hash; Version=(Get-Item -LiteralPath $installation.Dll).VersionInfo.FileVersion
        Host=[Environment]::OSVersion.Version.ToString()
    }
    foreach ($mode in $environments) {
        if ($mode -eq 'Psec' -and !$psecAvailable) {
            Add-MatrixResult "$name / Psec" 'not run' 0
            continue
        }
        $caseEvidence = Join-Path $evidence "$name-$mode"
        $smokeArgs = @{PackageDirectory=$package; Version=$version; RuntimeRoot=$runtimeRoot;
            WorkDirectory=$work; EvidenceDirectory=$caseEvidence; RuntimeOnly=$true; Fork=$true}
        if ($mode -eq 'Psec' -and $HostArchitecture -eq 'arm64' -and $name -in 'MSYS2','Cygwin') {
            foreach ($sample in 1..8) {
                foreach ($hold in 'release','keep') {
                    $smokeArgs.EvidenceDirectory = Join-Path $caseEvidence "$hold-$sample"
                    Invoke-MatrixCase "$name / $mode / $hold-$sample" {
                        try {
                            if ($hold -eq 'keep') { $env:MSYS_SANDBOX_COMPAT_DIAG_KEEP_CYGHEAP = '1' }
                            & (Join-Path $tests 'release.ps1') @smokeArgs -Psec -NativeBridge $bridge
                        } finally {
                            Remove-Item Env:MSYS_SANDBOX_COMPAT_DIAG_KEEP_CYGHEAP -ErrorAction SilentlyContinue
                        }
                    }
                }
            }
            continue
        }
        Invoke-MatrixCase "$name / $mode" {
            switch ($mode) {
                'Bare' {
                    & (Join-Path $tests 'release.ps1') @smokeArgs -Direct -CompareRaw
                }
                'Psec' {
                    & (Join-Path $tests 'release.ps1') @smokeArgs -Psec -NativeBridge $bridge -CompareRaw:$true
                    if ($Expanded) {
                        $smokeArgs.EvidenceDirectory = Join-Path $caseEvidence 'direct'
                        & (Join-Path $tests 'release.ps1') @smokeArgs -Psec -Direct -CompareRaw
                    }
                }
                'AppContainer' {
                    & (Join-Path $tests 'appcontainer.ps1') -RuntimeRoot $runtimeRoot -BinaryDirectory $binaries `
                        -PackageDirectory $package -WorkDirectory $work -EvidenceDirectory $caseEvidence
                }
                'RestrictedToken' {
                    $chainArgs = @{RuntimeRoot=$runtimeRoot; BinaryDirectory=$binaries; WorkDirectory=$work;
                        NativeRelay=$true; PackagedShim=$shim; CompareRaw=[bool]$Expanded}
                    & (Join-Path $tests 'process-chain.ps1') @chainArgs -Environment WriteRestricted -EvidenceDirectory $caseEvidence
                    if ($Expanded) {
                        & (Join-Path $tests 'process-chain.ps1') @chainArgs -Environment FullRestricted `
                            -EvidenceDirectory (Join-Path $caseEvidence 'full')
                    }
                }
            }
        }
    }
}
if ($HostArchitecture -eq 'arm64' -and $Runtime -in 'All','GitBash' -and
    ($psecAvailable -or $environments -contains 'Bare')) {
    Invoke-MatrixCase 'Git Bash / x64 shim / ARM64 relay' {
        $psec = if ($psecAvailable) { $launcher } else { '' }
        & (Join-Path $PSScriptRoot 'run-mixed-arm.ps1') -BuildRoot $Root -GitRoot $runtimes.GitBash `
            -WorkDirectory $work -EvidenceDirectory (Join-Path $evidence 'mixed-arm') -PsecLauncher $psec
    }
}
if ($psecAvailable -and $HostArchitecture -eq 'arm64' -and $Runtime -in 'All','GitBash') {
    Invoke-MatrixCase 'Git Bash rc0 / Psec / native bridge comparison' {
        $rcRoot = Join-Path $Root 'git-rc0'
        & (Join-Path $PSScriptRoot 'install-runtimes.ps1') -Root $rcRoot -Runtimes GitBash -GitReleaseTag 'v2.98.0-rc0.windows.1' `
            -GitReleaseSha256 'fc8b99722345eb6919713b455cd9054776f173f58c1304775f50936bb119cd99'
        $rcArgs = @{PackageDirectory=$package; Version=$version; RuntimeRoot=(Join-Path $rcRoot 'git');
            WorkDirectory=$work; EvidenceDirectory=(Join-Path $evidence 'git-rc0-relay'); RuntimeOnly=$true;
            Fork=$true; Psec=$true; NativeBridge=$bridge; CompareRaw=$true}
        & (Join-Path $tests 'release.ps1') @rcArgs
    }
}
$rows = @('| Case | Result | Seconds |','| --- | --- | --- |')
$rows += $results | ForEach-Object { "| $($_.Case) | $($_.Result) | $($_.Seconds) |" }
$rows | Set-Content -LiteralPath (Join-Path $evidence 'matrix.md') -Encoding ascii
if ($env:GITHUB_STEP_SUMMARY) { Add-Content -LiteralPath $env:GITHUB_STEP_SUMMARY -Value $rows }
$rows
if ($failures.Count) { throw "Failed cases: $($failures -join ', ')" }
