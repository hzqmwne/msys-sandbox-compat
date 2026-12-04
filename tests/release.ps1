#requires -Version 5.1
param(
    [Parameter(Mandatory)][string]$PackageDirectory,
    [Parameter(Mandatory)][string]$Version,
    [Alias('RuntimeRoot')][string]$GitRoot = 'C:\Program Files\Git',
    [string]$WorkDirectory,
    [string]$EvidenceDirectory,
    [string]$PsecLauncher,
    [string]$NativeBridge,
    [switch]$Psec,
    [switch]$Fork,
    [switch]$Direct,
    [switch]$CompareRaw,
    [switch]$DiagnosticOpenFileHandoff,
    [switch]$DiagnosticMapViewHandoff,
    [switch]$DiagnosticDllEntryHandoff,
    [switch]$DiagnosticFixedAllocHandoff,
    [switch]$RuntimeOnly,
    [switch]$PackageOnly
)
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'common.ps1')

$package = (Resolve-Path -LiteralPath $PackageDirectory).Path
$state = New-TestWorkDirectory 'release-smoke' $WorkDirectory
$bin = Join-Path $package 'bin'
$shim = Join-Path $bin 'msys-sandbox-compat-shim.exe'
$launcher = Join-Path $bin 'psec-run.exe'
if ((@(Get-ChildItem -LiteralPath $bin -Force).Name | Sort-Object) -join ' ' -ne
    'msys-sandbox-compat-shim.exe psec-run.exe') {
    throw 'Expected exactly the two standalone programs in bin'
}
$runtimeFiles = @('bin/msys-sandbox-compat-shim.exe','bin/psec-run.exe','LICENSE',
    'share/msys-sandbox-compat/licenses/LICENSE.detours','share/msys-sandbox-compat/licenses/LICENSE.mxc',
    'share/msys-sandbox-compat/licenses/LICENSE.flatbuffers','share/msys-sandbox-compat/licenses/LICENSE.nlohmann')
foreach ($file in $runtimeFiles) {
    if (!(Test-Path -LiteralPath (Join-Path $package $file) -PathType Leaf)) { throw "Missing $file" }
}
if ($RuntimeOnly) {
    $actualFiles = Get-ChildItem -LiteralPath $package -Recurse -File -Force | ForEach-Object {
        $_.FullName.Substring($package.Length + 1).Replace('\', '/')
    }
    $differences = Compare-Object $runtimeFiles $actualFiles
    if ($differences) { throw ('Unexpected release package contents: ' + ($differences.InputObject -join ', ')) }
}
foreach ($programPath in $shim,$launcher) {
    foreach ($option in '-V','--version') {
        $result = Invoke-TestProcess (New-TestProcessInfo $programPath @($option) $state)
        if ($result.ExitCode -ne 0 -or $result.Output.Trim() -cne $Version -or $result.Error) {
            throw "Expected version $Version from $(Split-Path $programPath -Leaf) $option"
        }
    }
}
$result = Invoke-TestProcess (New-TestProcessInfo $launcher @('--help') $state)
if ($result.ExitCode -ne 0 -or $result.Output -notmatch '--policy=FILE' -or $result.Error) {
    throw 'Expected psec-run help'
}

if ($PackageOnly) { return }
if (!$EvidenceDirectory) { $EvidenceDirectory = $state }
New-Item -ItemType Directory -Force $EvidenceDirectory | Out-Null
$runtime = Get-TestRuntime $GitRoot
if ($Fork) { Copy-Item -LiteralPath (Join-Path $PSScriptRoot 'fixtures/fork.pl') -Destination $state }
$canary = Join-Path $state 'canary.txt'
[IO.File]::WriteAllText($canary, 'release-canary')
$program = @'
set -eu
export PATH=/usr/bin:/bin
test "$(printf 'b\na\n' | sort | head -n 1)" = a
test "$( (exec /usr/bin/bash --noprofile --norc -c 'printf exec-ok') )" = exec-ok
printf allowed > release-write.txt
test "$(cat release-write.txt)" = allowed
if [ -f fork.pl ]; then
    perl ./fork.pl 3 > fork.tap
    grep -q 'fork from a secondary POSIX thread works' fork.tap
    if grep -q '^not ok' fork.tap; then exit 83; fi
fi
if [ "$1" = isolated ]; then
    if cat canary.txt; then exit 81; fi
    if printf forbidden > canary.txt; then exit 82; fi
else
    test "$(cat canary.txt)" = release-canary
fi
echo RELEASE-SMOKE-PASS
exit 37
'@
[IO.File]::WriteAllText((Join-Path $state 'smoke.sh'), ($program.Replace([Environment]::NewLine, [string][char]10) + [char]10))
$mode = if ($Psec) { 'isolated' } else { 'ordinary' }
$bashArgs = @($runtime.Bash,'--noprofile','--norc','./smoke.sh',$mode)
$shimArgs = @('--terminal=inherit','--native-relay=on')
if ($DiagnosticOpenFileHandoff) { $shimArgs += '--diagnostic-openfile-handoff' }
if ($DiagnosticMapViewHandoff) { $shimArgs += '--diagnostic-mapview-handoff' }
if ($DiagnosticDllEntryHandoff) { $shimArgs += '--diagnostic-dllentry-handoff' }
if ($DiagnosticFixedAllocHandoff) { $shimArgs += '--diagnostic-fixed-alloc-handoff' }
$target = $bashArgs
if ($NativeBridge) {
    $NativeBridge = (Resolve-Path -LiteralPath $NativeBridge).Path
    $target = @($NativeBridge,'--relay','1') + $bashArgs
} elseif (!$Direct) {
    $cmd = Join-Path $env:SystemRoot 'System32/cmd.exe'
    [IO.File]::WriteAllLines((Join-Path $state 'smoke.cmd'), @(
        '@echo off',
        ('"{0}" --noprofile --norc ./smoke.sh %1' -f $runtime.Bash.Replace('%','%%')),
        'exit /b %errorlevel%'
    ))
    $target = @($cmd,'/d','/c','smoke.cmd',$mode)
}
$policyArgs = @()
if ($Psec) {
    if ($PsecLauncher) { $launcher = (Resolve-Path -LiteralPath $PsecLauncher).Path }
    $policy = Join-Path $state 'policy.json'
    $readonly = @($env:SystemRoot,$runtime.Root,$package)
    if ($NativeBridge) { $readonly += (Split-Path $NativeBridge -Parent) }
    Write-TestJson $policy @{filesystem=@{
        readonlyPaths=$readonly; readwritePaths=@($state); deniedPaths=@($canary)
    }}
    $policyArgs = @("--policy=$policy",'--psec-version=auto','--log-level=info','--')
    $shimArgs += @('--log-level=trace',"--log-file=$state/shim.log")
}
if ($CompareRaw) {
    # The raw bridge verifies that the native process has no shim hooks.
    $rawTarget = if ($NativeBridge) { @($NativeBridge,'1') + $bashArgs } else { $target }
    $info = if ($Psec) { New-TestProcessInfo $launcher ($policyArgs + $rawTarget) $state }
            else { New-TestProcessInfo $rawTarget[0] ($rawTarget | Select-Object -Skip 1) $state }
    try { $raw = Invoke-TestProcess $info 30000 }
    catch {
        if (!$Psec) { throw }
        $raw = [pscustomobject]@{ExitCode=$null; Output=''; Error=($_ | Out-String)}
    }
    Save-TestOutput $raw $EvidenceDirectory 'raw'
    Write-TestJson (Join-Path $EvidenceDirectory 'raw.json') @{ExitCode=$raw.ExitCode}
    if (!$Psec -and ($raw.ExitCode -ne 37 -or $raw.Output.Trim() -cne 'RELEASE-SMOKE-PASS')) {
        throw "Ordinary direct workload failed. Evidence: $EvidenceDirectory"
    }
    if ($Psec -and [IO.File]::ReadAllText($canary) -cne 'release-canary') {
        throw 'The unmodified program changed the denied file'
    }
}
$shimCommand = @($shim) + $shimArgs + '--' + $target
$info = if ($Psec) { New-TestProcessInfo $launcher ($policyArgs + $shimCommand) $state }
        else { New-TestProcessInfo $shim ($shimArgs + '--' + $target) $state }
try {
    $result = Invoke-TestProcess $info 30000
    Save-TestOutput $result $EvidenceDirectory 'shim'
    Write-TestJson (Join-Path $EvidenceDirectory 'shim.json') @{ExitCode=$result.ExitCode}
    if ($result.ExitCode -ne 37 -or $result.Output.Trim() -cne 'RELEASE-SMOKE-PASS' -or
        ($Psec -and ($result.Error -notmatch '\[PSEC\] native contract=1\.\d+\b' -or
            $result.Error -notmatch 'canary\.txt: Permission denied' -or
            [IO.File]::ReadAllText($canary) -cne 'release-canary')) -or (!$Psec -and $result.Error)) {
        throw "Smoke exit $($result.ExitCode) in $mode. Evidence: $EvidenceDirectory`n$($result.Output)$($result.Error)"
    }
    if ($Psec) { $result.Error -split '\r?\n' | Where-Object { $_ -match '^\[PSEC\] native contract=' } }
    Write-Output "RELEASE-SMOKE-PASS mode=$mode runtime=$($runtime.Root)"
} finally {
    foreach ($name in 'fork.tap','shim.log') {
        $file = Join-Path $state $name
        if ($state -ne $EvidenceDirectory -and (Test-Path -LiteralPath $file)) {
            Copy-Item -LiteralPath $file -Destination $EvidenceDirectory
        }
    }
}
