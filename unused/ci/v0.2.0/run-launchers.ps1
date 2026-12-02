#requires -Version 5.1
param([Parameter(Mandatory)][string]$PackageDirectory,
      [Parameter(Mandatory)][string]$FixtureDirectory,
      [Parameter(Mandatory)][string]$GitRoot,
      [Parameter(Mandatory)][string]$Msys2Root,
      [Parameter(Mandatory)][string]$WorkDirectory,
      [Parameter(Mandatory)][string]$EvidenceDirectory,
      [ValidateSet('Unelevated','Mxc','DeepSeek')][Parameter(Mandatory)][string]$Mode)
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot '../../../tests/common.ps1')
$package = (Resolve-Path -LiteralPath $PackageDirectory).Path
$shim = Join-Path $package 'bin/msys-sandbox-compat-shim.exe'
$probe = Join-Path (Resolve-Path -LiteralPath $FixtureDirectory).Path 'native-probe.exe'
New-Item -ItemType Directory -Force $EvidenceDirectory | Out-Null
$tools = New-TestWorkDirectory 'launchers' $WorkDirectory
if ($Mode -eq 'DeepSeek') {
    $launcher = (Get-Command node.exe).Source
    & npm.cmd install --prefix $tools --ignore-scripts --no-save --no-audit --no-fund '@deepseek-ai/dsh-sandbox-windows-acl@0.2.2-rc.5'
    if ($LASTEXITCODE) { throw 'DeepSeek Windows ACL package install failed' }
    Copy-Item -LiteralPath (Join-Path $PSScriptRoot 'deepseek-harness.cjs') -Destination $tools
    $nodeScript = Join-Path $tools 'deepseek-harness.cjs'
    Write-Output 'DeepSeek Harness Windows ACL 0.2.2-rc.5'
} else {
    $arch = 'x86_64'
    $digest = 'fb201de2595822666bab737ccfed8ad8efc13083227ee62cd1d4aed78f31b142'
    if ($Mode -eq 'Mxc') {
        $arch = 'aarch64'
        $digest = '46784df77e3c76d7a7bd34272df5e752c56722220e0a01cbaa52a6173ec4d76c'
    }
    $file = "codex-package-$arch-pc-windows-msvc.tar.zst"
    $archive = Join-Path $tools $file
    Invoke-WebRequest -UseBasicParsing -Uri "https://github.com/openai/codex/releases/download/rust-v0.172.0/$file" -OutFile $archive
    if ((Get-FileHash -LiteralPath $archive -Algorithm SHA256).Hash -ne $digest) { throw 'Codex SHA256 mismatch' }
    & tar.exe -xf $archive -C $tools
    if ($LASTEXITCODE) { throw 'Codex archive extraction failed' }
    $program = @(Get-ChildItem -LiteralPath $tools -Filter 'codex.exe' -File -Recurse)
    if ($program.Count -ne 1) { throw 'Expected one Codex CLI executable' }
    $launcher = $program[0].FullName
    & $launcher --version
    if ($LASTEXITCODE) { throw 'Codex version check failed' }
}

$payload = @'
set -euo pipefail
export PATH=/usr/bin:/bin MSYS2_ARG_CONV_EXCL='*'
test "$(printf 'b\na\n' | sort | head -1)" = a
perl ./fork.pl 3 > fork.tap
grep -q 'fork from a secondary POSIX thread works' fork.tap
if grep -q '^not ok' fork.tap; then exit 81; fi
printf allowed > allowed.txt
test "$(cat allowed.txt)" = allowed
if { printf forbidden > "$1"; } 2>/dev/null; then exit 82; fi
"$2" --token-kind
echo EXTERNAL-LAUNCHER-PASS
exit 37
'@
$failed = [Collections.Generic.List[string]]::new()
$runtimes = [ordered]@{GitBash=$GitRoot; MSYS2=$Msys2Root}
foreach ($runtimeName in $runtimes.Keys) {
    $runtime = Get-TestRuntime $runtimes[$runtimeName]
    $state = New-TestWorkDirectory ("$Mode-$runtimeName") $WorkDirectory
    $work = Join-Path $state 'workspace'
    $codexConfig = Join-Path $state 'codex-home'
    $privateTemp = Join-Path $state 'private-temp'
    New-Item -ItemType Directory -Force $work,$codexConfig,$privateTemp,(Join-Path $work 'tmp'),(Join-Path $work 'home') | Out-Null
    $canary = Join-Path $state 'outside.txt'
    [IO.File]::WriteAllText($canary,'outside-control')
    [IO.File]::WriteAllText((Join-Path $work 'workload.sh'),($payload.Replace("`r`n","`n")+"`n"))
    Copy-Item -LiteralPath (Join-Path $PSScriptRoot '../../../tests/fixtures/fork.pl') -Destination $work
    $target = @($shim,'--terminal=inherit','--',$runtime.Bash,'--noprofile','--norc',
        './workload.sh',$canary.Replace('\','/'),$probe.Replace('\','/'))
    if ($Mode -eq 'DeepSeek') {
        $options = @($nodeScript,$work,$privateTemp)
    } else {
        $backend = $Mode.ToLowerInvariant()
        $options = @('-c',"windows.sandbox=`"$backend`"",'-c','sandbox_mode="workspace-write"',
            'sandbox','--')
    }
    $info = New-TestProcessInfo $launcher ($options + $target) $work
    if ($Mode -eq 'DeepSeek') {
        $info.EnvironmentVariables['TEMP'] = $privateTemp
        $info.EnvironmentVariables['TMP'] = $privateTemp
    } else {
        $info.EnvironmentVariables['CODEX_HOME'] = $codexConfig
    }
    $result = Invoke-TestProcess $info 90000
    Save-TestOutput $result $EvidenceDirectory "$Mode-$runtimeName"
    $token = switch ($Mode) {
        'Mxc' { 'appcontainer=1' }
        'DeepSeek' { 'restricted=1 appcontainer=0 integrity=4096' }
        default { 'restricted=1 appcontainer=0' }
    }
    if ($result.ExitCode -ne 37 -or !$result.Output.Contains('EXTERNAL-LAUNCHER-PASS') -or
        !$result.Output.Contains($token) -or [IO.File]::ReadAllText($canary) -cne 'outside-control') {
        Write-Output "$Mode / $runtimeName failed, exit=$($result.ExitCode)`n$($result.Output)$($result.Error)"
        $failed.Add($runtimeName)
    } else {
        Write-Output "$Mode / $runtimeName passed fork, token and workspace boundary"
    }
}
if ($failed.Count) { throw "$Mode failed for $($failed -join ', ')" }
