#requires -Version 5.1
param(
    [Parameter(Mandatory)][string]$PackageDirectory,
    [Parameter(Mandatory)][string]$RuntimeRoot,
    [Parameter(Mandatory)][string]$RecipeDirectory,
    [Parameter(Mandatory)][string]$WorkDirectory,
    [Parameter(Mandatory)][string]$EvidenceDirectory
)
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot '../common.ps1')

$package = (Resolve-Path -LiteralPath $PackageDirectory).Path
$runtime = Get-TestRuntime $RuntimeRoot
if ($runtime.Kind -ne 'msys') { throw 'The m4 workload requires MSYS2' }
$recipe = (Resolve-Path -LiteralPath $RecipeDirectory).Path
$evidence = (New-Item -ItemType Directory -Force -Path $EvidenceDirectory).FullName

# Keep absolute makepkg paths inside MSYS2. Only this case's private parent is writable.
function New-M4State([string]$Name) {
    $parent = Join-Path $runtime.Root ('m4-' + [guid]::NewGuid().ToString('N'))
    $state = Join-Path $parent $Name
    New-Item -ItemType Directory -Path $parent,$state,"$state/tmp","$state/home" | Out-Null
    return $state
}
$shimState = New-M4State 'm4-shim'
$rawState = New-M4State 'm4-raw'
Copy-Item -LiteralPath $recipe -Destination (Join-Path $shimState 'recipe') -Recurse
Write-TestJson (Join-Path $evidence 'runtime.json') @{
    Version=(Get-Item -LiteralPath $runtime.Dll).VersionInfo.FileVersion
    Sha256=(Get-FileHash -LiteralPath $runtime.Dll).Hash
    Host=[Environment]::OSVersion.Version.ToString()
}

# Fetch and verify package sources outside PSEC. Both builds use that same source cache.
$prepare = 'export MSYSTEM=MSYS PATH=/usr/bin:/bin; cd recipe && exec makepkg --verifysource --noconfirm --skippgpcheck'
$result = Invoke-TestProcess (New-TestProcessInfo $runtime.Bash @('--noprofile','--norc','-c',$prepare) $shimState) 180000
Save-TestOutput $result $evidence 'sources'
if ($result.ExitCode) { throw "MSYS2 source staging failed (exit=$($result.ExitCode))" }

$payload = @'
set -euo pipefail
export MSYSTEM=MSYS PATH=/usr/bin:/bin HOME="$PWD/home"
export TMPDIR="$PWD/tmp" TMP="$PWD/tmp" TEMP="$PWD/tmp"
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
echo MSYS2-PSEC-BUILD-PASS
'@
[IO.File]::WriteAllText((Join-Path $shimState 'workload.sh'), ($payload.Replace([Environment]::NewLine,[string][char]10) + [char]10))
Copy-Item -LiteralPath "$shimState/recipe","$shimState/workload.sh" -Destination $rawState -Recurse

$launcher = Join-Path $package 'bin/psec-run.exe'
$shim = Join-Path $package 'bin/msys-sandbox-compat-shim.exe'
$contract = Get-TestPsecContract $launcher $WorkDirectory
$cases = [ordered]@{ raw=$rawState; shim=$shimState }
$results = foreach ($name in $cases.Keys) {
    $state = $cases[$name]
    $logs = (New-Item -ItemType Directory -Force -Path (Join-Path $evidence $name)).FullName
    $policy = Join-Path $state 'policy.json'
    Write-TestJson $policy @{filesystem=@{
        readonlyPaths=@($env:SystemRoot,$runtime.Root,$package)
        readwritePaths=@((Split-Path -Parent $state))
    }}
    $options = @("--policy=$policy","--psec-version=$contract",'--log-level=info','--')
    if ($name -eq 'shim') { $options += @($shim,'--terminal=inherit','--') }
    $options += @($runtime.Bash,'--noprofile','--norc','./workload.sh')
    try {
        $result = Invoke-TestProcess (New-TestProcessInfo $launcher $options $state) 1510000
    } catch {
        $result = [pscustomobject]@{ExitCode=-1; Output=''; Error=$_.Exception.Message}
    }
    Save-TestOutput $result $logs 'workload'
    Get-ChildItem -LiteralPath "$state/recipe" -File | Where-Object Name -Match '\.log$|^package\.sha256$|^m4-pe\.txt$' |
        Copy-Item -Destination $logs
    [pscustomobject]@{
        Case=$name; ExitCode=$result.ExitCode
        NativePsec=(Test-PsecContractLog $result $contract)
        BuiltAndRan=($result.ExitCode -eq 0 -and $result.Output -match '(?m)^MSYS2-PSEC-BUILD-PASS\r?$')
    }
}
Write-TestJson (Join-Path $evidence 'summary.json') $results
$results | Format-Table -AutoSize | Out-String | Write-Output
$control = $results | Where-Object Case -eq 'raw'
$qualified = $results | Where-Object Case -eq 'shim'
if (!$control.NativePsec -or !$qualified.NativePsec -or !$qualified.BuiltAndRan) {
    throw "The m4 comparison did not qualify the shim in native PSEC. Evidence: $evidence"
}
