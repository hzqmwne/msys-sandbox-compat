#requires -Version 5.1
param([Parameter(Mandatory)][string]$PackageDirectory,
      [Parameter(Mandatory)][string]$BinaryDirectory,
      [Parameter(Mandatory)][string]$SuiteDirectory,
      [Parameter(Mandatory)][string]$RuntimeRoot,
      [Parameter(Mandatory)][string]$WorkDirectory,
      [Parameter(Mandatory)][string]$EvidenceDirectory,
      [string]$PsecLauncher,
      [ValidateSet('Token','Psec')][string]$Mode,
      [switch]$WritableRuntime)
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot '../common.ps1')
. (Join-Path $PSScriptRoot 'msys2-shared-memory.ps1')
$package = (Resolve-Path -LiteralPath $PackageDirectory).Path
$binaries = (Resolve-Path -LiteralPath $BinaryDirectory).Path
$suite = (Resolve-Path -LiteralPath $SuiteDirectory).Path
$runtime = Get-TestRuntime $RuntimeRoot
if ($WritableRuntime) {
    . (Join-Path $PSScriptRoot 'msys2-writable-runtime.ps1')
    $hostedPolicy = New-HostedMsys2Policy $runtime $package $Mode
}
$state = if ($Mode -eq 'Psec') {
    New-Msys2PsecState $runtime.Root 'msys2-tests'
} else {
    New-TestWorkDirectory 'msys2-tests' $WorkDirectory
}
$testSuite = Join-Path $state 'suite'
New-Item -ItemType Directory -Force $testSuite,$EvidenceDirectory | Out-Null
Get-ChildItem -LiteralPath $suite -Force | Where-Object Name -notin '.git','.github' |
    Copy-Item -Destination $testSuite -Recurse -Force
$shim = Join-Path $package 'bin/msys-sandbox-compat-shim.exe'
$bootstrap = @'
set -eu
export MSYSTEM=MSYS PATH=/usr/bin:/usr/bin/core_perl:/opt/bin:/bin
export HOME="$PWD/home" TMPDIR="$PWD/tmp" TMP="$PWD/tmp" TEMP="$PWD/tmp"
export CC=gcc CXX=g++ FC=gfortran
cd ./suite
if ! test -d ./toolchain; then
    printf 'Cannot see the staged toolchain from %s\n' "$PWD" >&2
    ls -ld . ./toolchain >&2
    exit 81
fi
exec /usr/bin/bash ./run-tests.sh
'@
$bashArgs = @($runtime.Bash,'--noprofile','--norc','-c',$bootstrap)
if ($Mode -eq 'Psec') {
    $launcher = if ($PsecLauncher) { (Resolve-Path -LiteralPath $PsecLauncher).Path }
                else { Join-Path $package 'bin/psec-run.exe' }
    $policy = Join-Path $state 'policy.json'
    $contract = if ($WritableRuntime) { '1.1' } else { Get-TestPsecContract $launcher $WorkDirectory }
    $config = @{filesystem=@{readonlyPaths=@($env:SystemRoot,$runtime.Root,$package);
        readwritePaths=@((Split-Path -Parent $state))}}
    # All upstream groups share one process tree and policy in the complete suite.
    if ($WritableRuntime) {
        $config = $hostedPolicy
    } elseif ($contract -eq '1.1') {
        $config.network = @{ingress=@{hostLoopback='allow'}}
        if ($env:ABI -eq 'arm64') {
            $config.filesystem.readwritePaths += Get-Msys2SharedMemoryPath $runtime $state $EvidenceDirectory
        }
    }
    Write-TestJson $policy $config
    Copy-Item -LiteralPath $policy -Destination $EvidenceDirectory
    $prefix = @("--policy=$policy","--psec-version=$contract",'--log-level=info','--')
} else {
    $launcher = Join-Path (Get-TestFixtureDirectory $binaries) 'restricted-run.exe'
    $staged = Initialize-RestrictedTestFiles $binaries $state $shim
    $shim = Join-Path $staged 'msys-sandbox-compat.exe'
    $prefix = @('write',$state,'--timeout-ms=840000')
}
$shimOptions = @('--terminal=inherit')
if ($Mode -eq 'Psec') {
    $shimLog = Join-Path $state 'shim.log'
    $shimOptions += @('--log-level=trace',"--log-file=$shimLog")
}
$info = New-TestProcessInfo $launcher ($prefix + @($shim) + $shimOptions + '--' + $bashArgs) $state
$info.EnvironmentVariables['MSYSTEM'] = 'MSYS'
$info.EnvironmentVariables['MSYS2_PATH_TYPE'] = 'strict'
$info.EnvironmentVariables['CHERE_INVOKING'] = '1'
$info.EnvironmentVariables['TMPDIR'] = (Join-Path $state 'tmp').Replace('\','/')
$result = Invoke-TestProcess $info 900000
Save-TestOutput $result $EvidenceDirectory "msys2-tests-$Mode"
if ($shimLog -and (Test-Path -LiteralPath $shimLog)) {
    Copy-Item -LiteralPath $shimLog -Destination $EvidenceDirectory
    if ($result.ExitCode) { Get-Content -LiteralPath $shimLog -Tail 32 }
}
Write-Output $result.Output
Write-Output $result.Error
$groups = [regex]::Matches($result.Output, '(?m)^::group::test: (\w+)\r?$')
$expected = 'toolchain rust python cmake autotools golang fortran ruby perl nodejs runtime ada tools makepkg libtool gettext keyring'
if ($Mode -eq 'Token' -and $result.ExitCode -and $result.Error -match "symbolic link 'deepcopy'") {
    # Preserve the suite failure and compare the exact upstream case under the
    # same token in a fresh workspace, without the shim.
    $raw = New-TestWorkDirectory 'msys2-symlinks-control' $WorkDirectory
    Initialize-RestrictedTestFiles $binaries $raw (Join-Path $package 'bin/msys-sandbox-compat-shim.exe') | Out-Null
    Copy-Item -LiteralPath (Join-Path $suite 'runtime/symlinks') -Destination $raw -Recurse
    $baseline = New-TestProcessInfo $launcher @('write',$raw,$runtime.Bash,'-lc',
        'cd ./symlinks && exec bash ./test.sh') $raw
    $baseline.EnvironmentVariables['MSYSTEM'] = 'MSYS'
    $baseline.EnvironmentVariables['MSYS2_PATH_TYPE'] = 'strict'
    $baseline.EnvironmentVariables['CHERE_INVOKING'] = '1'
    $baseline.EnvironmentVariables['TMPDIR'] = (Join-Path $raw 'tmp').Replace('\','/')
    $control = Invoke-TestProcess $baseline 60000
    Save-TestOutput $control $EvidenceDirectory 'msys2-symlinks-raw-token'
    Write-Output "Unmodified runtime under the same WriteRestricted recipe, symlinks exit=$($control.ExitCode)"
    Write-Output $control.Error
}
if ($result.ExitCode -or (($groups | ForEach-Object { $_.Groups[1].Value }) -join ' ') -cne $expected -or
    ($Mode -eq 'Psec' -and !(Test-PsecContractLog $result $contract)) -or
    ($Mode -eq 'Token' -and $result.Error -notmatch '\[restricted\] mode=write .*appcontainer=0')) {
    throw "Official MSYS2 suite in $Mode failed, exit=$($result.ExitCode), groups started=$($groups.Count)"
}
Write-Output "Official MSYS2 MSYS-gcc completed all $($groups.Count) groups through the shim in $Mode"
