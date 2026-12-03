#requires -Version 5.1
param([Parameter(Mandatory)][string]$PackageDirectory,
      [Parameter(Mandatory)][string]$BinaryDirectory,
      [Parameter(Mandatory)][string]$RuntimeDirectory,
      [Parameter(Mandatory)][string]$Msys2Root,
      [Parameter(Mandatory)][string]$WorkDirectory,
      [Parameter(Mandatory)][string]$EvidenceDirectory,
      [string]$Wxc,
      [string]$PsecLauncher,
      [ValidateSet('Token','Psec','AppContainer')][string]$Mode = 'Token')
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot '../../../tests/common.ps1')

$tests = Join-Path $PSScriptRoot '../../../tests'
$package = (Resolve-Path -LiteralPath $PackageDirectory).Path
$binaries = (Resolve-Path -LiteralPath $BinaryDirectory).Path
$shim = Join-Path $package 'bin/msys-sandbox-compat-shim.exe'
$version = (& $shim --version).Trim()
if ($LASTEXITCODE -or $version -notmatch '^\d+\.\d+\.\d+$') { throw 'Invalid shim version' }
$runtimes = [ordered]@{GitBash=(Join-Path $RuntimeDirectory 'git'); MSYS2=$Msys2Root;
    Cygwin=(Join-Path $RuntimeDirectory 'cygwin')}
New-Item -ItemType Directory -Force $EvidenceDirectory | Out-Null
$failures = [Collections.Generic.List[string]]::new()
$started = Get-Date
function Invoke-Case([string]$CaseName, [scriptblock]$Body) {
    Write-Output "::group::$CaseName"
    try {
        $timer = [Diagnostics.Stopwatch]::StartNew()
        & $Body
        $status = 'pass'
    } catch {
        $status = 'fail'
        $failures.Add($CaseName)
        Write-Output ($_ | Out-String)
    } finally {
        Write-Output "::endgroup::"
    }
    $row = "| $CaseName | $status | $([math]::Round($timer.Elapsed.TotalSeconds,1)) |"
    if ($env:GITHUB_STEP_SUMMARY) { Add-Content -LiteralPath $env:GITHUB_STEP_SUMMARY -Value $row }
    Write-Output $row
}
if ($env:GITHUB_STEP_SUMMARY) {
    Add-Content -LiteralPath $env:GITHUB_STEP_SUMMARY -Value @(
        '', '| Runtime / launcher / isolation | Result | Seconds |','| --- | --- | --- |')
}
foreach ($name in $runtimes.Keys) {
    $runtimeRoot = $runtimes[$name]
    $runtime = Get-TestRuntime $runtimeRoot
    $state = New-TestWorkDirectory 'identity' $WorkDirectory
    $identity = Invoke-TestProcess (New-TestProcessInfo (Join-Path $runtime.Bin 'uname.exe') @('-a') $state)
    if ($identity.ExitCode -or $identity.Output -notmatch 'x86_64') { throw "$name is not an x64 runtime: $($identity | Out-String)" }
    Save-TestOutput $identity $EvidenceDirectory "$name-identity"
    Write-Output "$name $($identity.Output.Trim())"
    $releaseArgs = @{PackageDirectory=$package; Version=$version; RuntimeRoot=$runtimeRoot;
        WorkDirectory=$WorkDirectory; RuntimeOnly=$true; Fork=$true}
    if ($Mode -ne 'AppContainer') {
        Invoke-Case "$name / shim / ordinary" {
            & (Join-Path $tests 'release.ps1') @releaseArgs -EvidenceDirectory (Join-Path $EvidenceDirectory "$name-ordinary")
        }
    }
    if ($Mode -eq 'Token') {
        foreach ($token in 'FullRestricted','WriteRestricted') {
            Invoke-Case "$name / restricted-run / $token" {
                & (Join-Path $tests 'process-chain.ps1') -RuntimeRoot $runtimeRoot -BinaryDirectory $binaries `
                    -WorkDirectory $WorkDirectory -EvidenceDirectory (Join-Path $EvidenceDirectory "$name-$token") `
                    -Environment $token -NativeRelay -PackagedShim $shim
            }
        }
        if ($name -eq 'GitBash') {
            Invoke-Case 'GitBash / restricted-run / WriteRestricted / native Git hook' {
                & (Join-Path $tests 'git-hook.ps1') -GitRoot $runtimeRoot -BinaryDirectory $binaries `
                    -WorkDirectory $WorkDirectory -EvidenceDirectory (Join-Path $EvidenceDirectory 'GitBash-git-hook') `
                    -Environment WriteRestricted -PackagedShim $shim
            }
        }
    } elseif ($Mode -eq 'AppContainer') {
        $fixtures = Get-TestFixtureDirectory $binaries
        Invoke-Case "$name / appcontainer-run / AppContainer" {
            & (Join-Path $tests 'release.ps1') @releaseArgs `
                -AppContainerRunner (Join-Path $fixtures 'appcontainer-run.exe') `
                -NativeProbe (Join-Path $fixtures 'native-probe.exe') `
                -EvidenceDirectory (Join-Path $EvidenceDirectory "$name-appcontainer")
        }
    } else {
        $releaseArgs.PsecLauncher = $PsecLauncher
        foreach ($contract in '1.0','1.1') {
            Invoke-Case "$name / psec-run / PSEC $contract / direct" {
                & (Join-Path $tests 'release.ps1') @releaseArgs -Direct -Psec -PsecVersion $contract `
                    -EvidenceDirectory (Join-Path $EvidenceDirectory "$name-psec-$contract")
            }
        }
        Invoke-Case "$name / psec-run / PSEC 1.0 / AMD64 relay" {
            $bridge = Join-Path (Get-TestFixtureDirectory $binaries) 'native-bridge.exe'
            & (Join-Path $tests 'release.ps1') @releaseArgs -NativeBridge $bridge -Psec `
                -EvidenceDirectory (Join-Path $EvidenceDirectory "$name-psec-relay")
        }
        if ($Wxc) {
            Invoke-Case "$name / wxc-exec ARM64 / PSEC" {
                & (Join-Path $tests 'release.ps1') @releaseArgs -Direct -Wxc $Wxc `
                    -EvidenceDirectory (Join-Path $EvidenceDirectory "$name-wxc")
            }
        }
    }
}
if ($failures.Count) {
    if ($Mode -eq 'Psec') {
        $crashes = Get-WinEvent -FilterHashtable @{LogName='Application'; Id=1000; StartTime=$started} `
            -ErrorAction SilentlyContinue | Where-Object { $_.Message -match '(?im)Faulting application name: (perl|bash)\.exe\b' }
        if ($crashes) {
            [IO.File]::WriteAllText((Join-Path $EvidenceDirectory 'psec-application-errors.txt'),
                (($crashes | ForEach-Object Message) -join [Environment]::NewLine))
        }
    }
    throw "Failed cases: $($failures -join ', ')"
}
