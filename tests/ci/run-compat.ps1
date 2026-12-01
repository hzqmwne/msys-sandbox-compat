#requires -Version 5.1
param([Parameter(Mandatory)][string]$PackageDirectory,
      [Parameter(Mandatory)][string]$BinaryDirectory,
      [Parameter(Mandatory)][string]$RuntimeDirectory,
      [Parameter(Mandatory)][string]$Msys2Root,
      [Parameter(Mandatory)][string]$WorkDirectory,
      [Parameter(Mandatory)][string]$EvidenceDirectory,
      [string]$Wxc,
      [ValidateSet('Token','Psec')][string]$Mode = 'Token')
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot '../common.ps1')

$tests = Split-Path $PSScriptRoot -Parent
$package = (Resolve-Path -LiteralPath $PackageDirectory).Path
$binaries = (Resolve-Path -LiteralPath $BinaryDirectory).Path
$shim = Join-Path $package 'bin/msys-sandbox-compat-shim.exe'
$version = (& $shim --version).Trim()
if ($LASTEXITCODE -or $version -notmatch '^\d+\.\d+\.\d+$') { throw 'Invalid shim version' }
$runtimes = [ordered]@{GitBash=(Join-Path $RuntimeDirectory 'git'); MSYS2=$Msys2Root;
    Cygwin=(Join-Path $RuntimeDirectory 'cygwin')}
New-Item -ItemType Directory -Force $EvidenceDirectory | Out-Null
$failures = [Collections.Generic.List[string]]::new()
function Invoke-Case([string]$Name, [scriptblock]$Body) {
    Write-Output "::group::$Name"
    try {
        $timer = [Diagnostics.Stopwatch]::StartNew()
        & $Body
        $status = 'pass'
    } catch {
        $status = 'fail'
        $failures.Add($Name)
        Write-Output ($_ | Out-String)
    } finally {
        Write-Output "::endgroup::"
    }
    $row = "| $Name | $status | $([math]::Round($timer.Elapsed.TotalSeconds,1)) |"
    if ($env:GITHUB_STEP_SUMMARY) { Add-Content -LiteralPath $env:GITHUB_STEP_SUMMARY -Value $row }
    Write-Output $row
}
if ($env:GITHUB_STEP_SUMMARY) {
    Add-Content -LiteralPath $env:GITHUB_STEP_SUMMARY -Value @(
        '| Runtime / launcher / isolation | Result | Seconds |','| --- | --- | --- |')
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
    Invoke-Case "$name / shim / ordinary" {
        & (Join-Path $tests 'release.ps1') @releaseArgs -EvidenceDirectory (Join-Path $EvidenceDirectory "$name-ordinary")
    }
    if ($Mode -eq 'Token') {
        foreach ($token in 'FullRestricted','WriteRestricted') {
            Invoke-Case "$name / restricted-run / $token" {
                & (Join-Path $tests 'process-chain.ps1') -RuntimeRoot $runtimeRoot -BinaryDirectory $binaries `
                    -WorkDirectory $WorkDirectory -EvidenceDirectory (Join-Path $EvidenceDirectory "$name-$token") `
                    -Environment $token -NativeRelay
            }
        }
        $fixtures = Get-TestFixtureDirectory $binaries
        Invoke-Case "$name / appcontainer-run / AppContainer" {
            & (Join-Path $tests 'release.ps1') @releaseArgs `
                -AppContainerRunner (Join-Path $fixtures 'appcontainer-run.exe') `
                -NativeProbe (Join-Path $fixtures 'native-probe.exe') `
                -EvidenceDirectory (Join-Path $EvidenceDirectory "$name-appcontainer")
        }
    } else {
        foreach ($contract in '1.0','1.1') {
            Invoke-Case "$name / psec-run / PSEC $contract" {
                & (Join-Path $tests 'release.ps1') @releaseArgs -Psec -PsecVersion $contract `
                    -EvidenceDirectory (Join-Path $EvidenceDirectory "$name-psec-$contract")
            }
        }
        if ($Wxc) {
            Invoke-Case "$name / wxc-exec ARM64 / PSEC" {
                & (Join-Path $tests 'release.ps1') @releaseArgs -Wxc $Wxc `
                    -EvidenceDirectory (Join-Path $EvidenceDirectory "$name-wxc")
            }
        }
    }
}
if ($failures.Count) { throw "Failed cases: $($failures -join ', ')" }
