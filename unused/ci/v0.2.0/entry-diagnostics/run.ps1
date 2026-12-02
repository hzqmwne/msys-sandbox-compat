#requires -Version 5.1
param([Parameter(Mandatory)][string]$Root)

$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot '../../../../tests/common.ps1')

$Root = [IO.Path]::GetFullPath($Root)
$evidence = Join-Path $Root 'evidence'
$work = Join-Path $Root 'work'
New-Item -ItemType Directory -Force $evidence,$work,(Join-Path $work 'tmp'),(Join-Path $work 'home') | Out-Null
$platforms = [ordered]@{x64='x64'; arm64='ARM64'; arm64ec='ARM64EC'}
$executables = @{}
foreach ($abi in $platforms.Keys) {
    $build = Join-Path $Root $abi
    & cmake.exe -S $PSScriptRoot -B $build -A $platforms[$abi]
    if ($LASTEXITCODE) { throw "Could not configure $abi fixture" }
    & cmake.exe --build $build --config Release
    if ($LASTEXITCODE) { throw "Could not build $abi fixture" }
    $executables[$abi] = Join-Path $build 'Release/entry-probe.exe'
}

# Each parent reads its own ntdll and the maps of three children before resume.
$cases = @{}
foreach ($parent in $platforms.Keys) {
    $self = Invoke-TestProcess (New-TestProcessInfo $executables[$parent] @() $work)
    Save-TestOutput $self $evidence "$parent-self"
    if ($self.ExitCode -or $self.Output -notmatch "(?m)^probe-main abi=$parent\b") {
        throw "Could not confirm $parent fixture ABI"
    }
    foreach ($child in $platforms.Keys) {
        $case = "$parent-to-$child"
        $result = Invoke-TestProcess (New-TestProcessInfo $executables[$parent] @($executables[$child]) $work)
        Save-TestOutput $result $evidence $case
        if ($result.ExitCode) { throw "Suspended image inspection failed for $case" }
        $cases[$case] = $result.Output
    }
}
$entryNames = @([regex]::Matches($cases['arm64-to-x64'],'(?m)^entry (\S+)') |
    ForEach-Object { $_.Groups[1].Value })

$debugger = Join-Path ${env:ProgramFiles(x86)} 'Windows Kits/10/Debuggers/arm64/cdb.exe'
if (!(Test-Path -LiteralPath $debugger -PathType Leaf)) { throw 'Native ARM64 CDB is unavailable' }
$symbols = 'srv*' + (Join-Path $work 'symbols') + '*https://msdl.microsoft.com/download/symbols'
$calibration = Join-Path $work 'symbols.cdb'
$queries = @('.effmach arm64','.reload /f ntdll.dll','lm m ntdll')
foreach ($name in $entryNames) { $queries += "x ntdll!*$name*" }
[IO.File]::WriteAllLines($calibration, [string[]]($queries + 'q'))
$result = Invoke-TestProcess (New-TestProcessInfo $debugger @('-G','-y',$symbols,'-cf',$calibration,$executables.x64) $work)
Save-TestOutput $result $evidence 'ntdll-symbols'
$ntdll = [regex]::Match($result.Output,'(?m)^ModLoad:[ \t]+([a-f0-9`]+)[ \t]+[a-f0-9`]+[ \t]+ntdll\.dll[ \t\r]*$')
if (!$ntdll.Success) { throw 'CDB did not report the ntdll calibration base' }
$base = [Convert]::ToUInt64($ntdll.Groups[1].Value.Replace('`',''),16)
$rvas = @{}
foreach ($found in [regex]::Matches($result.Output,'(?m)^([a-f0-9`]+)[ \t]+ntdll!([^\s]+)[ \t]+\(')) {
    $rvas[$found.Groups[2].Value] = [Convert]::ToUInt64($found.Groups[1].Value.Replace('`',''),16) - $base
}
$classic = $rvas['LdrInitializeThunk']
$ec = $rvas['#LdrInitializeThunk']
if (!$classic -or !$ec -or $classic -eq $ec) { throw 'CDB did not resolve distinct classic and EC loader entries' }

# Trace from creation, before CDB's initial breakpoint. PDBs supply RVAs
# for this runner; the debugger binds them to the child's actual mapping.
$start = (Join-Path $work 'start.cdb').Replace('\','/')
$onCreate = (Join-Path $work 'child.cdb').Replace('\','/')
$onNtdll = (Join-Path $work 'ntdll.cdb').Replace('\','/')
$onClassic = (Join-Path $work 'classic.cdb').Replace('\','/')
$onEc = (Join-Path $work 'ec.cdb').Replace('\','/')
[IO.File]::WriteAllLines($start, [string[]]@(('sxe -c "$$<{0}" cpr' -f $onCreate),'sxd ibp','g'))
[IO.File]::WriteAllLines($onCreate, [string[]]@(('sxe -c "$$<{0}" ld:ntdll.dll' -f $onNtdll),'g'))
[IO.File]::WriteAllLines($onClassic, [string[]]@('.echo LOADER_HIT arm64','r pc','kv 4','g'))
[IO.File]::WriteAllLines($onEc, [string[]]@('.echo LOADER_HIT arm64ec','r pc','kv 4','g'))
$commands = @(
    '.effmach arm64'
    'lm m ntdll'
    ('bp0 /1 ntdll+0x{0:x} "$$<{1}"' -f $classic,$onClassic)
    ('bp1 /1 ntdll+0x{0:x} "$$<{1}"' -f $ec,$onEc)
)
$export = $rvas['EXP+#LdrInitializeThunk']
if ($export) {
    # A software breakpoint on the x64 FFS can change how it is dispatched.
    $commands += ('db ntdll+0x{0:x} L10' -f $export)
}
foreach ($name in $entryNames) {
    foreach ($symbol in @($name, "#$name", "EXP+#$name")) {
        if ($rvas[$symbol]) {
            $commands += ".echo API_SYMBOL $symbol"
            $commands += ('db ntdll+0x{0:x} L10' -f $rvas[$symbol])
        }
    }
}
[IO.File]::WriteAllLines($onNtdll, [string[]]($commands + 'g'))

$summary = @('| Child EXE | Loader entry hit | RVA |', '| --- | --- | --- |')
$missing = @()
foreach ($target in $platforms.Keys) {
    $log = Join-Path $evidence "$target-startup.cdb.log"
    $psi = New-TestProcessInfo $debugger @('-o','-G','-y',$symbols,'-logo',$log,'-cf',$start,
        $env:ComSpec,'/d','/c',$executables[$target]) $work
    $result = Invoke-TestProcess $psi 90000
    Save-TestOutput $result $evidence "$target-startup"
    $hits = @([regex]::Matches($result.Output,'(?m)^LOADER_HIT (arm64(?:ec)?)\r?$') |
        ForEach-Object { $_.Groups[1].Value })
    if ($result.ExitCode -or !$hits.Count -or $result.Output -notmatch "(?m)^probe-main abi=$target\b") {
        $missing += $target
    }
    foreach ($hit in $hits) {
        $rva = if ($hit -eq 'arm64') { $classic } else { $ec }
        $summary += ('| {0} | {1} | 0x{2:x} |' -f $target,$hit,$rva)
    }
}
$summary | Set-Content -LiteralPath (Join-Path $evidence 'loader-hits.md') -Encoding ascii
Write-Output $summary
if ($env:GITHUB_STEP_SUMMARY) { Add-Content -LiteralPath $env:GITHUB_STEP_SUMMARY -Value $summary }
if ($missing) { throw "Startup trace did not finish for: $($missing -join ', ')" }
