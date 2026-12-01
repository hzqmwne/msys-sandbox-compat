#requires -Version 5.1
param([Parameter(Mandatory)][string]$PackageDirectory,
      [Parameter(Mandatory)][string]$FixtureDirectory,
      [Parameter(Mandatory)][string]$WorkDirectory,
      [Parameter(Mandatory)][string]$EvidenceDirectory,
      [ValidateSet('1.0','1.1')][string[]]$Version = @('1.0','1.1'))
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot '../common.ps1')

$package = (Resolve-Path -LiteralPath $PackageDirectory).Path
$launcher = Join-Path $package 'bin/psec-run.exe'
$probe = Join-Path (Resolve-Path -LiteralPath $FixtureDirectory).Path 'native-probe.exe'
$state = New-TestWorkDirectory 'psec' $WorkDirectory
New-Item -ItemType Directory -Force $EvidenceDirectory | Out-Null
$allowed = Join-Path $state 'allowed.txt'
$denied = Join-Path $state 'denied.txt'
[IO.File]::WriteAllText($allowed, 'allowed')
[IO.File]::WriteAllText($denied, 'denied')
$policy = Join-Path $state 'policy.json'
Write-TestJson $policy @{filesystem=@{
    readonlyPaths=@($env:SystemRoot, $package, (Split-Path $probe -Parent))
    readwritePaths=@($state)
    deniedPaths=@($denied)
}}
foreach ($contract in $Version) {
    $argsForProbe = @("--policy=$policy","--psec-version=$contract",'--log-level=info',
        '--',$probe,'--file-access',$allowed,$denied)
    $result = Invoke-TestProcess (New-TestProcessInfo $launcher $argsForProbe $state) 30000
    Save-TestOutput $result $EvidenceDirectory "native-psec-$contract"
    if ($result.ExitCode -ne 37 -or $result.Output -notmatch 'allowed-read-error=0 denied-read-error=5' -or
        !$result.Error.Contains("[PSEC] native contract=$contract")) {
        throw "Native PSEC $contract control failed: $($result | Out-String)"
    }
    Write-Output "Native PSEC $contract passed allowed and denied file reads"
}

$shim = Join-Path $package 'bin/msys-sandbox-compat-shim.exe'
$ordinary = @(@{Name='ordinary-raw'; Program=$probe; Prefix=@()},
    @{Name='ordinary-relay'; Program=$shim; Prefix=@('--terminal=inherit','--',$probe)})
$psecPrefix = @("--policy=$policy","--psec-version=$($Version[0])",'--log-level=info','--')
$isolated = @(@{Name='psec-raw'; Program=$launcher; Prefix=($psecPrefix + $probe)},
    @{Name='psec-relay'; Program=$launcher; Prefix=($psecPrefix + @($shim,'--terminal=inherit','--',$probe))})
foreach ($test in ($ordinary + $isolated)) {
    $entries = Invoke-TestProcess (New-TestProcessInfo $test.Program ($test.Prefix + '--startup-entries') $state) 30000
    Save-TestOutput $entries $EvidenceDirectory $test.Name
    Write-Output "$($test.Name) exit=$($entries.ExitCode)`n$($entries.Output)$($entries.Error)"
}
