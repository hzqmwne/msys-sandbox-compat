#requires -Version 5.1
param([Parameter(Mandatory)][string]$PackageDirectory,
      [Parameter(Mandatory)][string]$FixtureDirectory,
      [Parameter(Mandatory)][string]$WorkDirectory,
      [Parameter(Mandatory)][string]$EvidenceDirectory,
      [string]$Launcher,
      [ValidateSet('1.0','1.1')][string[]]$Version = @('1.0','1.1'))
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot '../../../tests/common.ps1')

$package = (Resolve-Path -LiteralPath $PackageDirectory).Path
if (!$Launcher) { $Launcher = Join-Path $package 'bin/psec-run.exe' }
$Launcher = (Resolve-Path -LiteralPath $Launcher).Path
$probe = Join-Path (Resolve-Path -LiteralPath $FixtureDirectory).Path 'native-probe.exe'
$state = New-TestWorkDirectory 'psec' $WorkDirectory
New-Item -ItemType Directory -Force $EvidenceDirectory | Out-Null
$allowed = Join-Path $state 'allowed.txt'
$denied = Join-Path $state 'denied.txt'
[IO.File]::WriteAllText($allowed, 'allowed')
[IO.File]::WriteAllText($denied, 'denied')
$policy = Join-Path $state 'policy.json'
Write-TestJson $policy @{filesystem=@{
    readonlyPaths=@($env:SystemRoot, $package, (Split-Path $probe -Parent) | Select-Object -Unique)
    readwritePaths=@($state)
    deniedPaths=@($denied)
}}
$failures = [Collections.Generic.List[string]]::new()
$available = [Collections.Generic.List[string]]::new()
$rows = @('| Native PSEC contract | Result |', '| --- | --- |')
foreach ($contract in $Version) {
    $argsForProbe = @("--policy=$policy","--psec-version=$contract",'--log-level=info',
        '--',$probe,'--file-access',$allowed,$denied)
    $result = Invoke-TestProcess (New-TestProcessInfo $Launcher $argsForProbe $state) 30000
    Save-TestOutput $result $EvidenceDirectory "native-psec-$contract"
    if ($result.ExitCode -eq 37 -and $result.Output -match 'allowed-read-error=0 denied-read-error=5' -and
        $result.Error -match ('\[PSEC\] native contract=' + [regex]::Escape($contract) + '\b')) {
        $status = 'pass'
        $available.Add($contract)
    } elseif ($result.ExitCode -eq 1 -and $result.Error -match
              'load processmodel\.dll failed \(126\)|native PSEC exports required|requested PSEC contract is unavailable|PSEC fs_deny unavailable') {
        $status = 'capability unavailable'
        $failures.Add("$contract ($status)")
    } else {
        $status = 'fail'
        $failures.Add("$contract ($status)")
        Write-Output ($result | Out-String)
    }
    $rows += "| $contract | $status |"
}
$rows | Set-Content -LiteralPath (Join-Path $EvidenceDirectory 'native-psec-status.md') -Encoding ascii
if ($env:GITHUB_STEP_SUMMARY) { Add-Content -LiteralPath $env:GITHUB_STEP_SUMMARY -Value $rows }
Write-Output $rows
if ($failures.Count) { throw "Native PSEC controls did not pass: $($failures -join ', ')" }

$shim = Join-Path $package 'bin/msys-sandbox-compat-shim.exe'
$ordinary = @(@{Name='ordinary-raw'; Program=$probe; Prefix=@()},
    @{Name='ordinary-relay'; Program=$shim; Prefix=@('--terminal=inherit','--',$probe)})
$psecPrefix = @("--policy=$policy","--psec-version=$($available[0])",'--log-level=info','--')
$isolated = @(@{Name='psec-raw'; Program=$Launcher; Prefix=($psecPrefix + $probe)},
    @{Name='psec-relay'; Program=$Launcher; Prefix=($psecPrefix + @($shim,'--terminal=inherit','--',$probe))})
foreach ($test in ($ordinary + $isolated)) {
    $entries = Invoke-TestProcess (New-TestProcessInfo $test.Program ($test.Prefix + '--startup-entries') $state) 30000
    Save-TestOutput $entries $EvidenceDirectory $test.Name
    Write-Output "$($test.Name) exit=$($entries.ExitCode)`n$($entries.Output)$($entries.Error)"
}
