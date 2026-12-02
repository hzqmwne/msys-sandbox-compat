#requires -Version 5.1
param([Parameter(Mandatory)][string]$BuildDirectory,
      [Parameter(Mandatory)][string]$EvidenceDirectory,
      [string]$SymbolPath,
      [ValidateSet('LdrpInitialize','LdrpInitializeProcess')][string]$EntryPoint = 'LdrpInitialize',
      [switch]$ResolveOnly)

$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot '../common.ps1')
$build = (Resolve-Path -LiteralPath $BuildDirectory).Path
$evidence = (New-Item -ItemType Directory -Force $EvidenceDirectory).FullName
$state = New-TestWorkDirectory 'loader-experiment' $build
if (!$SymbolPath) {
    $SymbolPath = 'srv*' + (Join-Path $state 'symbols') + '*https://msdl.microsoft.com/download/symbols'
}
$cdb = Join-Path ${env:ProgramFiles(x86)} 'Windows Kits/10/Debuggers/x64/cdb.exe'
$probe = Join-Path $build 'tests/bin/native-probe.exe'
$fixed = Join-Path $build 'tests/bin/import-name/import-name-fixed.exe'
$shim = Join-Path $build 'bin/msys-sandbox-compat-loader-experiment.exe'
$commands = Join-Path $state 'symbols.cdb'
[IO.File]::WriteAllLines($commands,@('.reload /f ntdll.dll','lm m ntdll',
    'x ntdll!*LdrpInitialize*','u ntdll!LdrInitializeThunk L10','q'))
$symbols = Invoke-TestProcess (New-TestProcessInfo $cdb @('-G','-y',$SymbolPath,'-cf',$commands,$probe) $state) 90000
Save-TestOutput $symbols $evidence 'x64-loader-symbols'
$base = [regex]::Match($symbols.Output,'(?m)^([a-f0-9]+`[a-f0-9]+)[ \t]+[a-f0-9]+`[a-f0-9]+[ \t]+ntdll[ \t]')
if ($symbols.ExitCode -ne 0 -or !$base.Success) {
    Write-Output $symbols.Output
    Write-Output $symbols.Error
    throw 'Could not identify the x64 ntdll image base'
}
if ($EntryPoint -eq 'LdrpInitializeProcess') {
    $processSymbols = [regex]::Matches($symbols.Output,'(?m)^([a-f0-9`]+)[ \t]+ntdll!LdrpInitializeProcess[ \t]*\(')
    if ($processSymbols.Count -ne 1) {
        Write-Output $symbols.Output
        Write-Output $symbols.Error
        throw 'Could not identify a unique x64 LdrpInitializeProcess symbol'
    }
    $entryAddress = $processSymbols[0].Groups[1].Value
    $entryName = 'ntdll!LdrpInitializeProcess'
} else {
    # A hotpatched image can have more than one symbol with this name. The direct
    # call in the exported thunk is the candidate, even with only export symbols.
    $directCallPattern = '(?m)^[a-f0-9`]+[ \t]+e8[a-f0-9]{8}[ \t]+call[ \t]+([^\r\n]+?)[ \t]+\(([a-f0-9`]+)\)'
    $beforeContinue = @()
    $foundContinue = $false
    foreach ($call in [regex]::Matches($symbols.Output,$directCallPattern)) {
        if ($call.Groups[1].Value -eq 'ntdll!NtContinue') { $foundContinue = $true; break }
        $beforeContinue += $call
    }
    if (!$foundContinue -or $beforeContinue.Count -ne 1) {
        Write-Output $symbols.Output
        Write-Output $symbols.Error
        throw 'Could not identify a unique x64 startup call before NtContinue'
    }
    $entryName = $beforeContinue[0].Groups[1].Value
    $entryAddress = $beforeContinue[0].Groups[2].Value
}
$rva = ([Convert]::ToUInt64($entryAddress.Replace('`',''),16) -
    [Convert]::ToUInt64($base.Groups[1].Value.Replace('`',''),16)).ToString('x')
if ($ResolveOnly) {
    Write-Output $rva
    return
}
Write-Output "x64 loader entry=$entryName RVA=$rva"

$layoutOnly = @('--no-conpty','--trace','--disable-module','dll-placement',
    '--disable-module','propagation','--disable-module','ipc','--disable-module','process-dacl',
    '--disable-module','token-dacl','--disable-module','heap-window')
$cases = @(
    @{Name='raw-base'; Arguments=($layoutOnly + @('--disable-module','exe-placement',$fixed,'000')); Entry=''}
    @{Name='thunk-relocation'; Arguments=($layoutOnly + @($fixed,'000')); Entry=''}
    @{Name='ldrp-relocation'; Arguments=($layoutOnly + @($fixed,'000')); Entry=$rva}
    @{Name='ldrp-relay'; Arguments=@('--no-conpty','--trace',$probe,'--startup-entries'); Entry=$rva}
)
$failed = @()
foreach ($case in $cases) {
    $info = New-TestProcessInfo $shim $case.Arguments $state
    $info.EnvironmentVariables['MSYS_SANDBOX_COMPAT_TEST_LOADER_RVA'] = $case.Entry
    if ($case.Name -ne 'ldrp-relay') {
        $info.EnvironmentVariables['MSYS_SANDBOX_COMPAT_TEST_FORCE_RELOCATE'] = '1'
    }
    $result = Invoke-TestProcess $info 30000
    Save-TestOutput $result $evidence $case.Name
    Write-Output ("{0} exit=0x{1:x8}" -f $case.Name,$result.ExitCode)
    Write-Output $result.Output
    Write-Output $result.Error
    $matched = switch ($case.Name) {
        'raw-base' { $result.Output -match 'hooks=000 base=((?!0*170000000\b)[0-9a-f]+) pc-base=\1\b' }
        'ldrp-relay' { $result.Output -match '(?m)^NtCreateUserProcess=e9' }
        default { $result.Output -match 'hooks=000 base=0*170000000 pc-base=0*170000000\b' -and
            $result.Error -match 'preferred EXE mapped 0*170000000\b' }
    }
    if ($result.ExitCode -ne 0 -or !$matched) { $failed += $case.Name }
}
if ($failed) { throw "Failed x64 loader cases: $($failed -join ', ')" }
