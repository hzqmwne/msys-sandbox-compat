#requires -Version 5.1
param(
    [Parameter(Mandatory)][string]$PackageDirectory,
    [Parameter(Mandatory)][string]$Version,
    [Alias('RuntimeRoot')][string]$GitRoot = 'C:\Program Files\Git',
    [ValidateSet('1.0','1.1')][string]$PsecVersion = '1.0',
    [string]$WorkDirectory,
    [string]$EvidenceDirectory,
    [string]$AppContainerRunner,
    [string]$NativeProbe,
    [string]$NativeBridge,
    [switch]$Direct,
    [string]$Wxc,
    [string]$PsecLauncher,
    [switch]$Psec,
    [switch]$Fork,
    [switch]$RuntimeOnly
)
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'common.ps1')
if (@($Psec,$Wxc,$AppContainerRunner).Where({ $_ }).Count -gt 1) {
    throw 'Select a single isolation launcher'
}
if ($Direct -and $NativeBridge) { throw 'Select direct Bash or an AMD64 relay' }
if ($NativeBridge) { $NativeBridge = (Resolve-Path -LiteralPath $NativeBridge).Path }
if ($EvidenceDirectory) { New-Item -ItemType Directory -Force $EvidenceDirectory | Out-Null }

$package = (Resolve-Path -LiteralPath $PackageDirectory).Path
$state = New-TestWorkDirectory 'release-smoke' $WorkDirectory
$runtime = Get-TestRuntime $GitRoot
if ($AppContainerRunner) {
    # Cygwin package files can have protected POSIX-derived ACLs. Stage the data
    # with inherited Windows ACLs so that the profile grant reaches those files.
    $runtimeCopy = New-TestWorkDirectory 'appcontainer-runtime' $WorkDirectory
    $robocopy = Join-Path $env:SystemRoot 'System32/robocopy.exe'
    $copy = Invoke-TestProcess (New-TestProcessInfo $robocopy @($runtime.Root,$runtimeCopy,
        '/E','/COPY:DAT','/DCOPY:DA','/SL','/SJ','/R:0','/W:0','/NFL','/NDL','/NJH','/NJS') $state) 180000
    if ($copy.ExitCode -ge 8) { throw "AppContainer runtime staging failed: $($copy.Output) $($copy.Error)" }
    $runtime = Get-TestRuntime $runtimeCopy
}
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

$bash = $runtime.Bash
$cmd = Join-Path $env:SystemRoot 'System32\cmd.exe'
$canary = Join-Path $state 'canary.txt'
[IO.File]::WriteAllText($canary, 'release-canary')
if ($Fork) {
    Copy-Item -LiteralPath (Join-Path $PSScriptRoot 'fixtures/fork.pl') -Destination $state
}
[IO.File]::WriteAllLines((Join-Path $state 'smoke.cmd'), @(
    '@echo off',
    ('"{0}" --noprofile --norc ./smoke.sh %1' -f $bash.Replace('%','%%')),
    'exit /b %errorlevel%'
))
$program = @'
set -eu
export PATH=/usr/bin:/bin
test "$(printf 'b\na\n' | sort | head -n 1)" = a
(printf allowed > release-write.txt)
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
[IO.File]::WriteAllText((Join-Path $state 'smoke.sh'), ($program.Replace("`r`n", "`n") + "`n"))
$isolated = $Psec -or $AppContainerRunner -or $Wxc
$target = @('--terminal=inherit','--',$cmd,'/d','/c','smoke.cmd')
if ($Direct -or $NativeBridge) {
    $bashArgs = @($bash,'--noprofile','--norc','./smoke.sh')
    $target = @('--terminal=inherit','--')
    if ($NativeBridge) {
        $target += @($NativeBridge,'--relay','1')
    }
    $target += $bashArgs
}
if ($isolated) {
    $shimLog = Join-Path $state 'shim.log'
    $target = @('--log-level=trace',"--log-file=$shimLog") + $target
}
if ($Psec -or $Wxc) {
    $policy = Join-Path $state 'policy.json'
    $config = @{filesystem=@{
        readonlyPaths=@($env:SystemRoot,$runtime.Root,$package)
        readwritePaths=@($state)
        deniedPaths=@($canary)
    }}
    if ($NativeBridge) { $config.filesystem.readonlyPaths += (Split-Path $NativeBridge -Parent) }
    if ($Wxc) {
        $config.version = '1.0.0'
        $config.containment = 'processcontainer'
        $config.process = @{cwd=$state; timeout=25000}
        $config.telemetry = @{enabled=$false}
        $launcher = $Wxc
        $wxcLog = Join-Path $state 'wxc.log'
        $options = @('--config',$policy,'--log-file',$wxcLog)
    } else {
        if ($PsecLauncher) { $launcher = (Resolve-Path -LiteralPath $PsecLauncher).Path }
        $options = @("--policy=$policy","--psec-version=$PsecVersion",'--log-level=info')
    }
    Write-TestJson $policy $config
    $info = New-TestProcessInfo $launcher ($options + '--' + $shim + $target + 'isolated') $state
} else {
    $info = New-TestProcessInfo $shim ($target + 'ordinary') $state
}

if ($AppContainerRunner) {
    if (!$NativeProbe) { throw 'AppContainer smoke requires the native access probe' }
    $profile = 'msys-compat-ci.' + [Guid]::NewGuid().ToString('N')
    $created = Invoke-TestProcess (New-TestProcessInfo $AppContainerRunner @('create',$profile) $state)
    $sid = $created.Output.Trim()
    if ($created.ExitCode -or $sid -notmatch '^S-1-15-2-(\d+-)+\d+$') { throw ($created | Out-String) }
    $paths = @($runtime.Root,$package,(Split-Path $NativeProbe -Parent),$state)
    $granted = [Collections.Generic.List[string]]::new()
    $icacls = Join-Path $env:SystemRoot 'System32/icacls.exe'
    function Set-FixtureAcl([string]$Path, [string[]]$Arguments) {
        $acl = Invoke-TestProcess (New-TestProcessInfo $icacls (@($Path) + $Arguments) $state)
        if ($acl.ExitCode) { throw "Fixture ACL failed: $($acl | Out-String)" }
    }
    try {
        foreach ($path in ($paths | Select-Object -Unique)) {
            $rights = if ($path -eq $state) { 'M' } else { 'RX' }
            Set-FixtureAcl $path @('/grant',"*${sid}:(OI)(CI)($rights)")
            $granted.Add($path)
        }
        Set-FixtureAcl $state @('/setintegritylevel','(OI)(CI)L')
        $owner = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
        Set-FixtureAcl $canary @('/grant:r',"*${owner}:F",'*S-1-5-18:F')
        Set-FixtureAcl $canary @('/inheritance:r')
        $prefix = @('run',$profile)
        $allowed = Join-Path $state 'smoke.sh'
        $probe = Invoke-TestProcess (New-TestProcessInfo $AppContainerRunner `
            ($prefix + @($NativeProbe,'--appcontainer-access',$allowed,$canary)) $state)
        if ($EvidenceDirectory) { Save-TestOutput $probe $EvidenceDirectory 'appcontainer-probe' }
        if ($probe.ExitCode -ne 37 -or $probe.Output -notmatch 'appcontainer=1' -or
            $probe.Output -notmatch 'allowed-read-error=0 denied-read-error=5') {
            throw "AppContainer access probe exit=$($probe.ExitCode): $($probe.Output) $($probe.Error)"
        }
        $shellTarget = @($shim,'--log-level=trace','--terminal=inherit','--',$bash,'--noprofile','--norc','./smoke.sh','isolated')
        $info = New-TestProcessInfo $AppContainerRunner ($prefix + $shellTarget) $state
        $result = Invoke-TestProcess $info 30000
    } finally {
        try {
            foreach ($path in $granted) { Set-FixtureAcl $path @('/remove:g',"*$sid") }
        } finally {
            $deleted = Invoke-TestProcess (New-TestProcessInfo $AppContainerRunner @('delete',$profile) $state)
            if ($deleted.ExitCode) { Write-Warning ($deleted | Out-String) }
        }
    }
} else {
    $result = Invoke-TestProcess $info 30000
}
if ($EvidenceDirectory) {
    Save-TestOutput $result $EvidenceDirectory 'smoke'
    $tap = Join-Path $state 'fork.tap'
    if (Test-Path -LiteralPath $tap) { Copy-Item -LiteralPath $tap -Destination $EvidenceDirectory }
    if ($shimLog -and (Test-Path -LiteralPath $shimLog)) { Copy-Item -LiteralPath $shimLog -Destination $EvidenceDirectory }
}
$nativeWxc = $false
if ($Wxc -and (Test-Path -LiteralPath $wxcLog)) {
    $nativeWxc = (Get-Content -Raw -LiteralPath $wxcLog) -match '"tier"\s*:\s*"base-container"'
    if ($EvidenceDirectory) { Copy-Item -LiteralPath $wxcLog -Destination $EvidenceDirectory }
}
if ($result.ExitCode -ne 37 -or $result.Output.Trim() -cne 'RELEASE-SMOKE-PASS' -or
    ($Psec -and $result.Error -notmatch ('\[PSEC\] native contract=' + [regex]::Escape($PsecVersion) + '\b')) -or
    ($Wxc -and !$nativeWxc) -or
    ($isolated -and ($result.Error -notmatch 'canary\.txt: Permission denied' -or
        [IO.File]::ReadAllText($canary) -cne 'release-canary')) -or (!$isolated -and $result.Error)) {
    if ($shimLog -and (Test-Path -LiteralPath $shimLog)) { Get-Content -LiteralPath $shimLog -Tail 28 }
    throw "Smoke exit $($result.ExitCode)`n$($result.Output)$($result.Error)"
}
if ($AppContainerRunner) { Write-Output 'RELEASE-APPCONTAINER-PASS: fork, denied canary and exit code' }
elseif ($Psec) { Write-Output 'RELEASE-PSEC-PASS: native relay, fork, denied canary and exit code' }
elseif ($Wxc) { Write-Output 'RELEASE-WXC-PASS: native relay, fork, denied canary and exit code' }
else { Write-Output 'RELEASE-PASS: installed binaries, native relay, fork and exit code' }
