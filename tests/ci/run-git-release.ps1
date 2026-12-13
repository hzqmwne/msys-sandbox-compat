#requires -Version 5.1
param(
    [Parameter(Mandatory)][string]$PackageDirectory,
    [Parameter(Mandatory)][string]$RuntimeRoot,
    [Parameter(Mandatory)][string]$WorkDirectory,
    [Parameter(Mandatory)][string]$EvidenceDirectory,
    [ValidateRange(1,20)][int]$Repetitions = 1,
    [switch]$Psec
)
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot '../common.ps1')

$package = (Resolve-Path -LiteralPath $PackageDirectory).Path
$runtime = Get-TestRuntime $RuntimeRoot
$state = New-TestWorkDirectory 'git-release' $WorkDirectory
$evidence = (New-Item -ItemType Directory -Force -Path $EvidenceDirectory).FullName
$payload = @'
set -euo pipefail
export PATH=/cmd:/usr/bin:/bin LC_ALL=C GIT_CONFIG_NOSYSTEM=1 GIT_TERMINAL_PROMPT=0
export HOME="$PWD/home" TMPDIR="$PWD/tmp" TMP="$PWD/tmp" TEMP="$PWD/tmp"
: > empty.gitconfig
export GIT_CONFIG_GLOBAL="$(cygpath -w "$PWD/empty.gitconfig")"
git --version
for ((round=1; round<=$1; round++)); do
    git init --quiet --template= --initial-branch=main "source-$round"
    (
        cd "source-$round"
        mkdir -p .git/hooks
        cat > .git/hooks/pre-commit <<'HOOK'
#!/bin/sh
set -eu
test "$(printf '%s\n' beta alpha | sort | head -n 1)" = alpha
printf 'hook-ok\n' > hook-result
HOOK
        chmod +x .git/hooks/pre-commit
        printf 'payload %s\n' "$round" > tracked.txt
        git add tracked.txt
        git -c user.name=Fixture -c user.email=fixture@example.invalid commit --quiet -m fixture
        test "$(cat hook-result)" = hook-ok
        test "$(git status --porcelain)" = '?? hook-result'
    )
    git clone --quiet --no-local "source-$round" "clone-$round"
    git -C "clone-$round" fsck --no-dangling
    test "$(git -C "clone-$round" rev-parse HEAD)" = "$(git -C "source-$round" rev-parse HEAD)"
    test "$(cat "clone-$round/tracked.txt")" = "payload $round"
done
echo GIT-RELEASE-WORKLOAD-PASS
'@
[IO.File]::WriteAllText((Join-Path $state 'workload.sh'), ($payload.Replace([Environment]::NewLine, [string][char]10) + [char]10))
$shim = Join-Path $package 'bin/msys-sandbox-compat-shim.exe'
$program = $shim
$arguments = @('--terminal=inherit','--',$runtime.Bash,'--noprofile','--norc','./workload.sh',"$Repetitions")
if ($Psec) {
    $program = Join-Path $package 'bin/psec-run.exe'
    $policy = Join-Path $state 'policy.json'
    Write-TestJson $policy @{filesystem=@{readonlyPaths=@($env:SystemRoot,$runtime.Root,$package); readwritePaths=@($state)}}
    $contract = Get-TestPsecContract $program $WorkDirectory
    $arguments = @("--policy=$policy","--psec-version=$contract",'--log-level=info','--',$shim) + $arguments
}
$result = Invoke-TestProcess (New-TestProcessInfo $program $arguments $state) 300000
Save-TestOutput $result $evidence 'workload'
Write-Output $result.Output
Write-Output $result.Error
if ($result.ExitCode -or $result.Output -notmatch '(?m)^GIT-RELEASE-WORKLOAD-PASS\r?$' -or
    ($Psec -and !(Test-PsecContractLog $result $contract))) {
    throw "The official Git release workload failed with exit $($result.ExitCode)"
}
