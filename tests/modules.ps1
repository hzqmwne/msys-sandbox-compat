param(
    [string]$BinaryDirectory = (Join-Path (Split-Path $PSScriptRoot -Parent) 'build\bin'),
    [string]$ArtifactDirectory
)
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'common.ps1')
$root = Split-Path $PSScriptRoot -Parent
$state = Join-Path $root 'unused\runtime\modules'
$evidence = Join-Path $root 'unused\evidence\current\modules'
if ($ArtifactDirectory) {
    $state = Join-Path $ArtifactDirectory 'runtime'
    $evidence = Join-Path $ArtifactDirectory 'evidence'
}
New-Item -ItemType Directory -Force $state,$evidence,(Join-Path $state 'tmp'),(Join-Path $state 'home') | Out-Null
$policy = Join-Path $state 'policy.json'
Write-TestJson $policy @{filesystem=@{readonlyPaths=@($env:SystemRoot,$root);readwritePaths=@($state);
    deniedPaths=@((Join-Path $PSScriptRoot 'fixtures\denied.txt'))}}

$launcher = Get-PsecLauncher $BinaryDirectory
$compat = Join-Path $BinaryDirectory 'msys-sandbox-compat.exe'
$fixtures = Get-TestFixtureDirectory $BinaryDirectory
$client = Join-Path $fixtures 'import-name\import-name-client.exe'
$fixedClient = Join-Path $fixtures 'import-name\import-name-fixed.exe'
$bridge = Join-Path $fixtures 'native-bridge.exe'
$exeAttempt = 'preferred EXE (mapped|mapping skipped)'

function Invoke-Case([string]$Name, [string[]]$Arguments, [string[]]$Required = @(),
                     [string[]]$Absent = @(), [int]$ExitCode = 0, [string]$CompatPath = $compat) {
    $info = New-TestProcessInfo $launcher (@("--policy=$policy",'--',$CompatPath,'--trace') + $Arguments) $state
    $result = Invoke-TestProcess $info
    Save-TestOutput $result $evidence $Name
    $output = $result.Output + $result.Error
    if ($result.ExitCode -ne $ExitCode) { throw "$Name exit=$($result.ExitCode) expected=$ExitCode" }
    foreach ($pattern in $Required) {
        if ($output -notmatch $pattern) { throw "$Name missing $pattern" }
    }
    foreach ($pattern in $Absent) {
        if ($output -match $pattern) { throw "$Name unexpectedly matched $pattern" }
    }
    Write-Output "$Name PASS"
}

Invoke-Case 'dll-placement-off' @('--modules=dll-placement:off','--',$client,'fdf') `
    @('hooks=fdf','released MSYS heap window','classification=skipped agent=prepared') `
    @('image mapping requested base',$exeAttempt)
Invoke-Case 'exe-placement-off' @('--modules=exe-placement:off','--',$client) `
    @('hooks=1fff','released MSYS heap window') @($exeAttempt)
Invoke-Case 'heap-window-off' @('--native-relay','--modules=heap-window:off',
    '--',$bridge,'--relay','0',$client) @('hooks=1fff') `
    @('released MSYS heap window',$exeAttempt)
Invoke-Case 'propagation-off' @('--propagation=off','--',$client,'1fbf') `
    @('hooks=1fbf','classification=msys agent=prepared')
Invoke-Case 'module-auto-and-on' @('--modules=dll-placement:auto','--propagation=on','--',$client,'1fff') `
    @('hooks=1fff','classification=skipped agent=prepared')
Invoke-Case 'native-named-auto-conpty' @('--conpty','--modules=named-objects:auto','--',$bridge,
    '--relay','0',$client) @('relay=1 hooks=1 named=0','hooks=1fff')
Invoke-Case 'native-named-auto' @('--modules=named-objects:auto','--',$bridge,'--relay','0',$client) `
    @('relay=1 hooks=1 named=0','hooks=1fff')
Invoke-Case 'native-named-off' @('--modules=named-objects:off','--',$bridge,'--relay','0',$client,'11e0') `
    @('relay=1 hooks=1 named=0','hooks=11e0')
Invoke-Case 'native-named-on' @('--modules=named-objects:on','--',$bridge,'--relay','--expect-named','0',$client) `
    @('relay=1 hooks=9 named=1','hooks=1fff')
Invoke-Case 'native-named-on-conpty' @('--conpty','--modules=named-objects:on','--',$bridge,
    '--relay','--expect-named','0',$client) @('relay=1 hooks=9 named=1','hooks=1fff')
Invoke-Case 'native-named-on-relay-off' @('--native-relay=off','--modules=named-objects:on',
    '--',$bridge,'0',$client,'000') @('classification=native agent=skipped','hooks=000')
Invoke-Case 'nested-shim-explicit-policy' @('--modules=named-objects:on','--',$bridge,'--relay',
    '--expect-named','1',$compat,'--modules=named-objects:off','--',$client,'11e0') `
    @('relay=1 hooks=9 named=1','nested launcher owns preparation','hooks=11e0')
Invoke-Case 'event-dacl-parent' @($client,'1fff','--event-dacl') `
    @('EVENT-DACL runtime-root=1 default-denied=1')
Invoke-Case 'named-objects-and-dacl-off' `
    @('--modules=named-objects:off,process-dacl:off,token-dacl:off','--',$client,'1060') @('hooks=1060')
Invoke-Case 'relay-with-token-dacl-off' @('--native-relay','--modules=token-dacl:off',
    '--',$bridge,'--relay','--change-default','0',$client,'1f7f') `
    @('relay=1 hooks=1','changed created=1 error=0 restored=1','hooks=1f7f')

Invoke-Case 'section-map-ex' @('--',$client,'--map-ex') `
    @('MAP-EX explicit=c0000018','fixed-base=0*170000000','image mapping retry with original base')

$layoutOff = @('--modules=heap-window:off,exe-placement:off,dll-placement:off')
$absentLayout = @('released MSYS heap window',$exeAttempt,'image mapping requested base')
Invoke-Case 'conpty-config' (@('--conpty','--no-native-relay') + $layoutOff + @('--',$client,'fdf')) `
    @('hooks=fdf') $absentLayout
Invoke-Case 'conpty-relay-config' (@('--conpty','--native-relay') + $layoutOff +
    @('--',$bridge,'--relay','1',$client,'fdf')) `
    @('relay=1 hooks=1','hooks=fdf') $absentLayout
Invoke-Case 'nested-shim-disable-relay' @($bridge,'--relay','0',$compat,'--no-native-relay',$client) `
    @('classification=msys agent=prepared','IMPORT-NAME-MATCH')
Invoke-Case 'propagation-relay-conflict' @('--propagation=off','--native-relay','--',$client) `
    @('--native-relay=on requires --propagation=on') @('IMPORT-NAME-MATCH') 2
Invoke-Case 'unknown-module' @('--modules=unknown:auto','--',$client) `
    @('unknown compatibility module') @('IMPORT-NAME-MATCH') 2
$allOff = $layoutOff + @('--propagation=off','--modules=named-objects:off,process-dacl:off,token-dacl:off')
Invoke-Case 'all-modules-off' ($allOff + @('--',$client,'000')) `
    @('classification=skipped agent=skipped','hooks=000') $absentLayout
$hostOnly = New-Item -ItemType Directory -Force (Join-Path $state 'host-only')
$standalone = Join-Path $hostOnly.FullName 'msys-sandbox-compat.exe'
Copy-Item -LiteralPath $compat -Destination $standalone -Force
$preparationOnly = @('--propagation=off','--modules=dll-placement:off,named-objects:off,process-dacl:off,token-dacl:off')
Invoke-Case 'root-preparation-without-agent' ($preparationOnly + @('--',$client,'000')) `
    @('hooks=000','classification=msys agent=skipped','released MSYS heap window') `
    @('image mapping requested base',$exeAttempt) -CompatPath $standalone
Invoke-Case 'fixed-root-exe-placement-only' ($preparationOnly +
    @('--modules=heap-window:off','--',$fixedClient,'000')) `
    @('hooks=000 base=0*170000000','preferred EXE mapped 0*170000000') @('released MSYS heap window')
Invoke-Case 'fixed-root-exe-placement-off' ($allOff + @('--',$fixedClient,'000')) `
    @('hooks=000 base=(?!0*170000000\b)[0-9a-f]+') @($exeAttempt)
$canary = Join-Path $PSScriptRoot 'fixtures\denied.txt'
$allowed = Join-Path $PSScriptRoot 'fixtures\allowed.txt'
$probe = Join-Path $fixtures 'native-probe.exe'
Invoke-Case 'all-modules-off-policy' ($allOff + @('--',$probe,'--file-access',$allowed,$canary)) `
    @('classification=skipped agent=skipped','allowed-read-error=0 denied-read-error=5') $absentLayout 37
