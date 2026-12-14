#requires -Version 5.1
param(
    [Parameter(Mandatory)][string]$Root,
    [Parameter(Mandatory)][string]$RuntimeRoot,
    [Parameter(Mandatory)][ValidateSet('git','cygwin')][string]$Suite
)
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot '../common.ps1')

$root = (Resolve-Path -LiteralPath $Root).Path
$runtime = Get-TestRuntime $RuntimeRoot
$shim = Join-Path $root 'packages/x64/bin/msys-sandbox-compat-shim.exe'
$evidence = (New-Item -ItemType Directory -Force -Path "$root/evidence").FullName
Write-Output (Get-FileHash -LiteralPath $runtime.Dll)

function Invoke-RuntimeCheck($Name, $Info, $ExpectedExit, $Pattern) {
    $result = Invoke-TestProcess $Info 300000 -CaptureTimeout
    Save-TestOutput $result $evidence $Name
    Write-Output "$Name exit=$($result.ExitCode)"
    Write-Output $result.Output
    Write-Output $result.Error
    if ($result.ExitCode -ne $ExpectedExit -or $result.Output -notmatch $Pattern) {
        throw "$Name failed"
    }
}

if ($Suite -eq 'cygwin') {
    if ($runtime.Kind -ne 'cygwin') { throw 'Expected cygwin1.dll' }
    $payload = @'
set -euo pipefail
export PATH=/usr/bin:/bin LC_ALL=C
uname -srv
[[ $(uname -s) == CYGWIN* ]]
test "$(printf 'beta\nalpha\n' | sort | head -n 1)" = alpha
(exec /bin/bash --noprofile --norc -c 'printf exec-ok') > result.txt
test "$(cat result.txt)" = exec-ok
if test "$1" = restricted; then
    test "$(cat readonly.txt)" = fixture-original
    if cat denied.txt; then exit 81; fi
fi
echo CYGWIN-PASS
exit 37
'@
    foreach ($mode in 'host','restricted') {
        $state = New-TestWorkDirectory $mode $root
        $arguments = @('--noprofile','--norc','-c',$payload.Replace("`r`n","`n"),'check',$mode)
        $program = $runtime.Bash
        if ($mode -eq 'restricted') {
            $bin = Join-Path $root 'fixtures/x64/bin'
            $stage = Initialize-RestrictedTestFiles $bin $state $shim
            $program = Join-Path (Get-TestFixtureDirectory $bin) 'restricted-run.exe'
            $arguments = @('write',$state,"$stage/msys-sandbox-compat.exe",'--terminal=inherit','--',$runtime.Bash) + $arguments
        }
        Invoke-RuntimeCheck $mode (New-TestProcessInfo $program $arguments $state) 37 '(?m)^CYGWIN-PASS\r?$'
    }
    return
}

if ($runtime.Kind -ne 'msys') { throw 'Expected PortableGit' }
$state = New-TestWorkDirectory 'git' $root
$payload = @'
set -eu
export PATH=/mingw64/bin:/usr/bin:/bin LC_ALL=C
export GIT_TEST_INSTALLED=/mingw64/bin
test "$(command -v git)" = "$GIT_TEST_INSTALLED/git"
git --version
test "$(git --version)" = 'git version 2.98.0-rc1.windows.1' || test "$(git --version)" = 'git version 2.98.0.rc1.windows.1'
cd ../upstream/t
exec /bin/sh "./$1"
'@
foreach ($test in 't1302-repo-version.sh','t1500-rev-parse.sh') {
    foreach ($mode in 'host','shim') {
        $program = $runtime.Bash
        $arguments = @('--noprofile','--norc','-c',$payload.Replace("`r`n","`n"),'check',$test)
        if ($mode -eq 'shim') {
            $program = $shim
            $arguments = @('--terminal=inherit','--',$runtime.Bash) + $arguments
        }
        Invoke-RuntimeCheck "$test-$mode" (New-TestProcessInfo $program $arguments $state) 0 '(?m)^ok [0-9]+ - (?!.*# skip).+'
    }
}
