#requires -Version 5.1
param(
    [string]$RuntimeRoot = 'C:\Program Files\Git',
    [string]$BinaryDirectory = (Join-Path (Split-Path $PSScriptRoot -Parent) 'build\bin'),
    [string]$PackageDirectory,
    [string]$WorkDirectory,
    [string]$EvidenceDirectory,
    [switch]$RequireDirect
)
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'common.ps1')

$runtime = Get-TestRuntime $RuntimeRoot
$binaries = (Resolve-Path -LiteralPath $BinaryDirectory).Path
$fixtures = Get-TestFixtureDirectory $binaries
$runner = Join-Path $fixtures 'appcontainer-run.exe'
$shim = 'msys-sandbox-compat-shim.exe'
$profile = 'msys-compat-ci.' + [Guid]::NewGuid().ToString('N')
if (!$PackageDirectory) { $PackageDirectory = Split-Path $binaries -Parent }
if (!$WorkDirectory) { $WorkDirectory = Split-Path $binaries -Parent }
$stage = Join-Path $WorkDirectory $profile
$bin = if ($runtime.Kind -eq 'cygwin') { 'bin' } else { 'usr/bin' }
$usrBin = Join-Path $stage $bin
$work = Join-Path $stage 'work'
New-Item -ItemType Directory -Force $usrBin,(Join-Path $stage 'tmp'),
    (Join-Path $work 'tmp'),(Join-Path $work 'home') | Out-Null
$shimSource = Join-Path $PackageDirectory "bin/$shim"
Copy-Item -LiteralPath $shimSource,(Join-Path $fixtures 'native-probe.exe') -Destination $stage
Copy-Item -LiteralPath $runtime.Bash,(Join-Path $runtime.Bin 'cat.exe') -Destination $usrBin
if ($runtime.Kind -eq 'cygwin') {
    Get-ChildItem -LiteralPath $runtime.Bin -Filter '*.dll' -File | Copy-Item -Destination $usrBin
} else {
    foreach ($file in 'msys-2.0.dll','msys-intl-8.dll','msys-iconv-2.dll') {
        Copy-Item -LiteralPath (Join-Path $runtime.Bin $file) -Destination $usrBin
    }
}
if (!$EvidenceDirectory) { $EvidenceDirectory = $stage }
New-Item -ItemType Directory -Force $EvidenceDirectory | Out-Null
$denied = Join-Path $work 'denied.txt'
[IO.File]::WriteAllText($denied, 'fixture canary')
$script = @'
set -eu -o pipefail
export PATH=/usr/bin:/bin
test "$(printf pipe-ok | cat)" = pipe-ok
(exec /usr/bin/bash --noprofile --norc -c 'printf exec-ok') > written.txt
test "$(cat written.txt)" = exec-ok
if cat denied.txt; then exit 81; fi
if printf forbidden > denied.txt; then exit 82; fi
../native-probe.exe --appcontainer-access written.txt denied.txt || test "$?" -eq 37
echo APPCONTAINER-SMOKE-PASS
exit 37
'@
[IO.File]::WriteAllText((Join-Path $work 'smoke.sh'), ($script.Replace("`r`n", "`n") + "`n"))

function Set-FixtureAcl([string]$Path, [string[]]$Options) {
    $icacls = Join-Path $env:SystemRoot 'System32/icacls.exe'
    $result = Invoke-TestProcess (New-TestProcessInfo $icacls (@($Path) + $Options) $work)
    if ($result.ExitCode) { throw "Could not set fixture ACL for $($Path) ($($Options[0])): $($result.Output) $($result.Error)" }
}

function Invoke-AppContainerCase([string]$Name, [string[]]$Arguments) {
    $info = New-TestProcessInfo $runner (@('run',$profile) + $Arguments) $work
    $info.RedirectStandardInput = $true
    $result = Invoke-TestProcess $info 30000
    Save-TestOutput $result $EvidenceDirectory $Name
    Write-TestJson (Join-Path $EvidenceDirectory "$Name.json") @{ExitCode=$result.ExitCode}
    return $result
}

$created = Invoke-TestProcess (New-TestProcessInfo $runner @('create',$profile) $work)
if ($created.ExitCode) { throw ("Could not create AppContainer profile: " + $created.Error) }
try {
    $sid = $created.Output.Trim()
    if ($sid -notmatch '^S-1-15-2-(\d+-)+\d+$') { throw 'Invalid AppContainer profile SID' }
    Set-FixtureAcl $stage @('/grant',"*${sid}:(OI)(CI)(RX)")
    Set-FixtureAcl $work @('/grant',"*${sid}:(OI)(CI)(M)")
    Set-FixtureAcl $work @('/setintegritylevel','(OI)(CI)L','/T')
    $owner = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
    Set-FixtureAcl $denied @('/grant:r',"*${owner}:F",'*S-1-5-18:F')
    Set-FixtureAcl $denied @('/inheritance:r')

    $bash = @((Join-Path $usrBin 'bash.exe'),'--noprofile','--norc','./smoke.sh')
    try { $raw = Invoke-AppContainerCase 'raw' $bash }
    catch {
        $raw = [pscustomobject]@{ExitCode=$null; Output=''; Error=($_ | Out-String)}
        Save-TestOutput $raw $EvidenceDirectory 'raw'
        Write-TestJson (Join-Path $EvidenceDirectory 'raw.json') @{ExitCode=$null}
    }
    $directPassed = $raw.ExitCode -eq 37 -and $raw.Output -match '(?m)^APPCONTAINER-SMOKE-PASS\r?$' -and
        $raw.Output -match '(?m)^appcontainer=1\r?$' -and
        $raw.Output -match 'allowed-read-error=0 denied-read-error=5'
    $compat = @((Join-Path $stage $shim),'--log-level=trace','--terminal=inherit','--')
    $result = Invoke-AppContainerCase 'shim' ($compat + $bash)
    if ($result.ExitCode -ne 37 -or $result.Output -notmatch '(?m)^APPCONTAINER-SMOKE-PASS\r?$' -or
        $result.Output -notmatch '(?m)^appcontainer=1\r?$' -or
        $result.Output -notmatch 'allowed-read-error=0 denied-read-error=5') {
        throw "AppContainer smoke exit=$($result.ExitCode), raw=$($raw.ExitCode). Evidence: $stage`n$($result.Output)$($result.Error)"
    }
    if ($RequireDirect -and !$directPassed) { throw "Direct AppContainer workload failed. Evidence: $EvidenceDirectory" }
    Write-Output "APPCONTAINER-SMOKE-PASS runtime=$($runtime.Root) raw=$($raw.ExitCode) shim=37 evidence=$EvidenceDirectory"
} finally {
    $deleted = Invoke-TestProcess (New-TestProcessInfo $runner @('delete',$profile) $work)
    if ($deleted.ExitCode) { throw ("Could not delete AppContainer profile: " + $deleted.Error) }
}
