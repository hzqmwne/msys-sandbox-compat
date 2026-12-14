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
$bins = @('mingw64','ucrt64','clangarm64','clang64') | Where-Object {
    Test-Path -LiteralPath (Join-Path $runtime.Root "$_/bin/git.exe") -PathType Leaf
}
Write-Output "PortableGit root=$($runtime.Root) prefixes=$($bins -join ',') inherited MSYSTEM=$env:MSYSTEM"
if (@($bins).Count -ne 1) { throw 'Expected one PortableGit toolchain directory' }
$prefix = [string]$bins
$state = New-TestWorkDirectory 'git' $root
$payload = @'
set -eu
trap 'echo "Failed at line $LINENO: $BASH_COMMAND" >&2' ERR
export GIT_TEST_INSTALLED="/$2/bin"
export PATH="$GIT_TEST_INSTALLED:/usr/bin:/bin" LC_ALL=C
printf 'MSYSTEM=%s PATH=%s root=%s\n' "$MSYSTEM" "$PATH" "$(cygpath -am /)"
resolved=$(command -v git)
printf 'git=%s expected=%s\n' "$resolved" "$GIT_TEST_INSTALLED/git.exe"
test "${resolved%.exe}" = "$GIT_TEST_INSTALLED/git"
test "$(cygpath -am "$GIT_TEST_INSTALLED/git.exe")" = "$3"
version=$(git --version)
echo "$version"
case "$version" in
    'git version 2.98.0-rc1.windows.1'|'git version 2.98.0.rc1.windows.1') ;;
    *) echo "Unexpected PortableGit version" >&2; exit 1 ;;
esac
exec_path=$(git --exec-path)
printf 'git --exec-path=%s\n' "$exec_path"
test "$(cygpath -am "$exec_path")" = "$(cygpath -am "/$2/libexec/git-core")"
cd ../upstream/t
echo "Checking prerequisites in $PWD"
ls -ld ../GIT-BUILD-OPTIONS ../templates/blt helper/test-tool.exe test-lib.sh "$1"
test -x helper/test-tool.exe
echo "Running $1"
exec /bin/sh "./$1"
'@
$failures = @()
foreach ($test in 't1302-repo-version.sh','t1500-rev-parse.sh') {
    foreach ($mode in 'host','shim') {
        $name = "$test-$mode"
        try {
            $program = $runtime.Bash
            $expected = $runtime.Root.Replace('\','/') + "/$prefix/bin/git.exe"
            $arguments = @('--noprofile','--norc','-c',$payload.Replace("`r`n","`n"),'check',$test,$prefix,$expected)
            if ($mode -eq 'shim') {
                $program = $shim
                $arguments = @('--terminal=inherit','--',$runtime.Bash) + $arguments
            }
            $info = New-TestProcessInfo $program $arguments $state
            foreach ($key in 'GIT_EXEC_PATH','GIT_TEST_EXEC_PATH','GIT_BUILD_DIR','BASH_ENV','MSYSTEM_PREFIX','MINGW_PREFIX') {
                $info.EnvironmentVariables.Remove($key)
            }
            $info.EnvironmentVariables['MSYSTEM'] = $prefix.ToUpperInvariant()
            Invoke-RuntimeCheck $name $info 0 '(?m)^ok [0-9]+ - (?!.*# skip).+'
        } catch {
            Write-Warning "$name failed: $_"
            $failures += $name
        }
    }
}
if ($failures.Count) { throw "Failed Git checks: $($failures -join ', ')" }
Write-Output 'All four Git checks passed'
