#requires -Version 5.1
param(
    [Parameter(Mandatory)][string]$PackageDirectory,
    [string]$BinaryDirectory,
    [Parameter(Mandatory)][string]$RuntimeRoot,
    [Parameter(Mandatory)][string]$WorkDirectory,
    [Parameter(Mandatory)][string]$EvidenceDirectory,
    [Parameter(Mandatory)][ValidateSet('ForkStress','Msys2Build')][string]$Case,
    [Parameter(Mandatory)][ValidateSet('Psec','Token')][string]$Mode,
    [string]$RecipeDirectory,
    [ValidateRange(1,100)][int]$ForkRounds = 8,
    [ValidateRange(1,1000)][int]$ThreadForks = 32
)
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot '../common.ps1')

$package = (Resolve-Path -LiteralPath $PackageDirectory).Path
$runtime = Get-TestRuntime $RuntimeRoot
$state = New-TestWorkDirectory $Case $WorkDirectory
New-Item -ItemType Directory -Force $EvidenceDirectory | Out-Null
$evidence = (Resolve-Path -LiteralPath $EvidenceDirectory).Path
Write-TestJson (Join-Path $evidence 'runtime.json') @{
    Dll=$runtime.Dll; Sha256=(Get-FileHash -LiteralPath $runtime.Dll).Hash
    Version=(Get-Item -LiteralPath $runtime.Dll).VersionInfo.FileVersion
    Host=[Environment]::OSVersion.Version.ToString(); Mode=$Mode
}

function Set-WorkloadEnvironment([Diagnostics.ProcessStartInfo]$Info) {
    $Info.EnvironmentVariables['PATH'] = $runtime.Bin + ';' + (Join-Path $env:SystemRoot 'System32')
    $Info.EnvironmentVariables['MSYSTEM'] = 'MSYS'
    $Info.EnvironmentVariables['MSYS2_PATH_TYPE'] = 'strict'
    $Info.EnvironmentVariables['TMPDIR'] = (Join-Path $state 'tmp').Replace('\','/')
}

if ($Case -eq 'ForkStress') {
    Copy-Item -LiteralPath (Join-Path $PSScriptRoot '../fixtures/fork.pl') -Destination $state
    $timeout = 300000
    $arguments = @("$ForkRounds","$ThreadForks")
    $payload = @'
set -euo pipefail
export PATH=/usr/bin:/bin
for ((i = 1; i <= $1; i++)); do
    printf 'fork round %d/%d\n' "$i" "$1"
    tap="fork-$i.tap"
    perl ./fork.pl "$2" > "$tap"
    grep -Eq '^1\.\.[0-9]+$' "$tap"
    if grep -q '^not ok' "$tap"; then exit 81; fi
    test "$(grep -c '^ok .*fork from a secondary POSIX thread works$' "$tap")" -eq "$2"
done
echo FORK-STRESS-PASS
'@
    $marker = 'FORK-STRESS-PASS'
} else {
    if (!$RecipeDirectory -or $runtime.Kind -ne 'msys') { throw 'An MSYS2 installation and m4 recipe are required' }
    $recipe = Join-Path $state 'recipe'
    Copy-Item -LiteralPath (Resolve-Path -LiteralPath $RecipeDirectory).Path -Destination $recipe -Recurse
    # Fetch only before entering the sandbox. makepkg checks the recipe's source digests.
    $prepare = 'cd recipe && makepkg --verifysource --noconfirm --skippgpcheck'
    $info = New-TestProcessInfo $runtime.Bash @('--noprofile','--norc','-c',$prepare) $state
    Set-WorkloadEnvironment $info
    $result = Invoke-TestProcess $info 180000
    Save-TestOutput $result $evidence 'sources'
    if ($result.ExitCode) { throw "MSYS2 source staging failed, exit=$($result.ExitCode). Evidence: $evidence" }

    $timeout = 1500000
    $arguments = @()
    $payload = @'
set -euo pipefail
export PATH=/usr/bin:/bin
cd recipe
makepkg --noconfirm --skippgpcheck --nocheck --log
shopt -s nullglob
packages=(m4-[0-9]*.pkg.tar.zst)
test "${#packages[@]}" -eq 1
sha256sum "${packages[0]}" > package.sha256
mkdir installed
tar -xf "${packages[0]}" -C installed usr/bin/m4.exe
objdump -p installed/usr/bin/m4.exe > m4-pe.txt
grep -iq 'DLL Name: msys-2.0.dll' m4-pe.txt
test "$(printf '%s\n' 'eval(6 * 7)' | ./installed/usr/bin/m4.exe)" = 42
echo MSYS2-BUILD-PASS
'@
    $marker = 'MSYS2-BUILD-PASS'
}

[IO.File]::WriteAllText((Join-Path $state 'workload.sh'), ($payload.Replace("`r`n","`n") + "`n"))
$shim = Join-Path $package 'bin/msys-sandbox-compat-shim.exe'
$prefix = @()
switch ($Mode) {
    'Psec' {
        $program = Join-Path $package 'bin/psec-run.exe'
        $policy = Join-Path $state 'policy.json'
        Write-TestJson $policy @{filesystem=@{readonlyPaths=@($env:SystemRoot,$runtime.Root,$package); readwritePaths=@($state)}}
        $prefix = @("--policy=$policy",'--psec-version=auto','--log-level=info','--',$shim)
    }
    'Token' {
        $program = Join-Path (Get-TestFixtureDirectory $BinaryDirectory) 'restricted-run.exe'
        $staged = Initialize-RestrictedTestFiles $BinaryDirectory $state $shim
        $prefix = @('write',$state,"--timeout-ms=$timeout",(Join-Path $staged 'msys-sandbox-compat.exe'))
    }
}

$target = @($runtime.Bash,'--noprofile','--norc','./workload.sh') + $arguments
$info = New-TestProcessInfo $program ($prefix + @('--terminal=inherit','--') + $target) $state
Set-WorkloadEnvironment $info
try {
    $result = Invoke-TestProcess $info ($timeout + 10000)
    Save-TestOutput $result $evidence 'workload'
    if ($result.ExitCode -or $result.Output -notmatch "(?m)^$marker\r?$" -or
        ($Mode -eq 'Psec' -and $result.Error -notmatch '\[PSEC\] native contract=1\.\d+\b') -or
        ($Mode -eq 'Token' -and $result.Error -notmatch '\[restricted\] mode=write .*appcontainer=0\b')) {
        throw "$Case failed in $Mode, exit=$($result.ExitCode). Evidence: $evidence"
    }
    Write-Output "$marker mode=$Mode runtime=$($runtime.Root)"
} finally {
    if ($Case -eq 'ForkStress') {
        Get-ChildItem -LiteralPath $state -Filter 'fork-*.tap' -File | Copy-Item -Destination $evidence
    } else {
        Get-ChildItem -LiteralPath $recipe -File | Where-Object Name -Match '\.log$|^package\.sha256$|^m4-pe\.txt$' |
            Copy-Item -Destination $evidence
        $configLogs = Join-Path $recipe 'src'
        if (Test-Path -LiteralPath $configLogs) {
            Get-ChildItem -LiteralPath $configLogs -Filter 'config.log' -File -Recurse |
                Copy-Item -Destination $evidence
        }
    }
}
