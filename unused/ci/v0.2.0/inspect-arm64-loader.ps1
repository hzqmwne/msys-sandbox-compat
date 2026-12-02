#requires -Version 5.1
param([Parameter(Mandatory)][string]$PackageDirectory,
      [Parameter(Mandatory)][string]$FixtureDirectory,
      [Parameter(Mandatory)][string]$WorkDirectory,
      [Parameter(Mandatory)][string]$EvidenceDirectory,
      [string]$Msys2Root)
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot '../../../tests/common.ps1')

$arch = [Runtime.InteropServices.RuntimeInformation]::ProcessArchitecture
if ($arch -ne 'Arm64') { throw "Expected native ARM64 PowerShell, found $arch" }
Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
public static class LoaderExports {
    [DllImport("kernel32.dll", CharSet=CharSet.Unicode, ExactSpelling=true)]
    public static extern IntPtr GetModuleHandleW(string module);
    [DllImport("kernel32.dll", CharSet=CharSet.Ansi, ExactSpelling=true)]
    public static extern IntPtr GetProcAddress(IntPtr module, string name);
}
'@
$ntdll = [LoaderExports]::GetModuleHandleW('ntdll.dll')
$exports = foreach ($name in 'LdrInitializeThunk','RtlUserThreadStart','NtCreateUserProcess') {
    $address = [LoaderExports]::GetProcAddress($ntdll,$name)
    if ($address -eq [IntPtr]::Zero) { throw "Missing native export $name" }
    $bytes = New-Object byte[] 8
    [Runtime.InteropServices.Marshal]::Copy($address,$bytes,0,$bytes.Length)
    '{0}-rva={1:x} bytes={2}' -f $name,($address.ToInt64()-$ntdll.ToInt64()),[BitConverter]::ToString($bytes).Replace('-','').ToLowerInvariant()
}
New-Item -ItemType Directory -Force $EvidenceDirectory | Out-Null
$EvidenceDirectory = (Resolve-Path -LiteralPath $EvidenceDirectory).Path
[IO.File]::WriteAllLines((Join-Path $EvidenceDirectory 'arm64-exports.txt'),[string[]]$exports)
Write-Output $exports

$debugger = Join-Path ${env:ProgramFiles(x86)} 'Windows Kits/10/Debuggers/arm64/cdb.exe'
if (Test-Path -LiteralPath $debugger -PathType Leaf) {
    $state = New-TestWorkDirectory 'arm64-debugger' $WorkDirectory
    $probe = Join-Path (Resolve-Path -LiteralPath $FixtureDirectory).Path 'native-probe.exe'
    $symbols = Join-Path $state 'symbols'
    $commands = Join-Path $state 'startup.cdb'
    [IO.File]::WriteAllLines($commands,@('.echo ARM64EC_INITIAL_BREAK','kv 12','.effmach arm64',
        '.echo ARM64_INITIAL_BREAK','kv 12','.reload /f ntdll.dll','lm m ntdll',
        'x ntdll!*LdrInitializeThunk*','x ntdll!*LdrpInitialize*',
        'x ntdll!*arm64x*dispatch*','x ntdll!*arm64x*check*',
        'x ntdll!*NtCreateDirectoryObject*','x ntdll!*NtOpenDirectoryObject*','q'))
    $arguments = @('-G','-y',"srv*$symbols*https://msdl.microsoft.com/download/symbols",'-cf',$commands,
        $probe,'--startup-entries')
    $result = Invoke-TestProcess (New-TestProcessInfo $debugger $arguments $state) 90000
    Save-TestOutput $result $EvidenceDirectory 'arm64-initial-break'
    Write-Output $result.Output
    Write-Output $result.Error
    if ($result.ExitCode -ne 0 -or $result.Output -notmatch '(?m)^ARM64_INITIAL_BREAK\r?$') {
        throw 'CDB did not reach the native stack capture command'
    }
} else {
    Write-Output 'Native cdb.exe is unavailable on this image'
    exit 1
}

# Resolve the exact variants in this runner's PDB. Breakpoint name matching
# can normalize # symbols to their classic ARM64 names.
function Get-LoaderRva([string]$Name) {
    $pattern = '(?m)^([0-9a-f`]+)\s+ntdll!' + [regex]::Escape($Name) + '[ \t]+\('
    $symbol = [regex]::Match($result.Output,$pattern)
    if (!$symbol.Success) { throw "CDB did not resolve ntdll!$Name" }
    [Convert]::ToUInt64($symbol.Groups[1].Value.Replace('`',''),16) - $moduleBase
}
$module = [regex]::Match($result.Output,'(?m)^ModLoad:[ \t]+([0-9a-f`]+)[ \t]+[0-9a-f`]+[ \t]+ntdll\.dll[ \t\r]*$')
if (!$module.Success) { throw 'Missing ntdll module base in the calibration trace' }
$moduleBase = [Convert]::ToUInt64($module.Groups[1].Value.Replace('`',''),16)
$nativeEntry = Get-LoaderRva '#LdrInitializeThunk'
$classicEntry = Get-LoaderRva 'LdrInitializeThunk'
$exportEntry = Get-LoaderRva 'EXP+#LdrInitializeThunk'
$afterConversion = Get-LoaderRva '#LdrpInitialize'
$initializeProcess = Get-LoaderRva '#LdrpInitializeProcess'
if (($nativeEntry -eq $classicEntry) -or ($nativeEntry -eq $exportEntry) -or ($classicEntry -eq $exportEntry)) {
    throw 'CDB did not resolve distinct loader entry points'
}
Write-Output ('ntdll RVAs ARM64EC={0:x} classic={1:x} export={2:x} initialize={3:x}' -f
    $nativeEntry,$classicEntry,$exportEntry,$initializeProcess)
$dispatchSlots = @{}
$dispatchReads = @(
    'lm m xtajit64*'
    foreach ($name in '_os_arm64x_dispatch_init','LdrpGuardArm64xDispatchIcallNoESFptr',
        '_os_arm64x_dispatch_call','_os_arm64x_dispatch_icall','_os_arm64x_dispatch_icall_cfg',
        '_os_arm64x_dispatch_call_no_redirect','_os_arm64x_dispatch_ret') {
        $address = [regex]::Match($result.Output, ('(?m)^([0-9a-f`]+)[ \t]+ntdll!' +
            [regex]::Escape($name) + '(?=[ \t\r\n]|$)'))
        if ($address.Success) {
            $rva = [Convert]::ToUInt64($address.Groups[1].Value.Replace('`',''),16) - $moduleBase
            $dispatchSlots[$name] = 'ntdll+0x{0:x}' -f $rva
            ".echo DISPATCH_SLOT $name"
            if ($name -eq '_os_arm64x_dispatch_init') {
                'dd ntdll+0x{0:x} L1' -f $rva
            } else {
                'dps ntdll+0x{0:x} L1' -f $rva
            }
        } else {
            ".echo DISPATCH_SYMBOL_UNAVAILABLE $name"
        }
    }
)

# Observe the child from the create-process event, before its initial break.
# Break only on the native implementations. Leave the x64 export bytes alone.
$shim = Join-Path (Resolve-Path -LiteralPath $PackageDirectory).Path 'bin/msys-sandbox-compat-shim.exe'
$remap = Join-Path (Resolve-Path -LiteralPath $FixtureDirectory).Path 'loader-remap.exe'
$startCommands = Join-Path $state 'trace-start.cdb'
$childCommands = Join-Path $state 'trace-child.cdb'
$moduleCommands = Join-Path $state 'trace-ntdll.cdb'
$entryCommands = Join-Path $state 'trace-entry.cdb'
$convertedCommands = Join-Path $state 'trace-after-context-conversion.cdb'
$initializeCommands = Join-Path $state 'trace-initialize.cdb'
$initialBreakCommands = Join-Path $state 'trace-initial-break.cdb'
$timingSetup = @()
if ($Msys2Root) {
    $runtime = Get-TestRuntime $Msys2Root
    $dispatchCall = $dispatchSlots['_os_arm64x_dispatch_call_no_redirect']
    $dispatchReturn = $dispatchSlots['_os_arm64x_dispatch_ret']
    if (!$dispatchCall -or !$dispatchReturn) { throw 'Missing emulator call or return dispatch symbol' }
    $callCommands = (Join-Path $state 'trace-dispatch-call.cdb').Replace('\','/')
    $emulatorCommands = (Join-Path $state 'trace-emulator-image.cdb').Replace('\','/')
    $returnedCommands = (Join-Path $state 'trace-dispatch-return.cdb').Replace('\','/')
    $ipcCommands = (Join-Path $state 'trace-runtime-ipc.cdb').Replace('\','/')
    $imageCommands = (Join-Path $state 'trace-runtime-image.cdb').Replace('\','/')
    [IO.File]::WriteAllLines($callCommands,@(
        '.echo LOADER_TIMING_FIRST_EMULATOR_CALL'
        'r x9'
        'ln @x9'
        'kv 12'
        ('bp9 /1 @lr "$$<{0}"' -f $returnedCommands)
        'g'
    ))
    [IO.File]::WriteAllLines($returnedCommands,@('.echo LOADER_TIMING_FIRST_EMULATOR_RETURN','r x8','kv 12','g'))
    [IO.File]::WriteAllLines($emulatorCommands,@(
        '.echo LOADER_TIMING_EMULATOR_DLL_MAPPED'
        '.lastevent'
        '.effmach arm64'
        '.reload /f xtajit64se.dll'
        ('dps {0} L1' -f $dispatchCall)
        ('dps {0} L1' -f $dispatchReturn)
        ('bp6 /1 xtajit64se!ExitToX64 "$$<{0}"' -f $callCommands)
        ('sxe -c "$$<{0}" ld:msys-2.0.dll' -f $imageCommands)
        'g'
    ))
    [IO.File]::WriteAllLines($ipcCommands,@('.echo LOADER_TIMING_RUNTIME_DIRECTORY_IPC','r pc','kv 16','g'))
    [IO.File]::WriteAllLines($imageCommands,@(
        '.echo LOADER_TIMING_RUNTIME_DLL_MAPPED'
        '.lastevent'
        'kv 12'
        ('dps {0} L1' -f $dispatchCall)
        ('dps {0} L1' -f $dispatchReturn)
        ('bp7 /1 ntdll+0x{0:x} "$$<{1}"' -f (Get-LoaderRva '#NtCreateDirectoryObject'),$ipcCommands)
        ('bp8 /1 ntdll+0x{0:x} "$$<{1}"' -f (Get-LoaderRva '#NtOpenDirectoryObject'),$ipcCommands)
        'g'
    ))
    $timingSetup = @('.if (@$t9 == 5) {{ sxe -c "$$<{0}" ld:xtajit64se.dll }}' -f $emulatorCommands)
}
$pebFields = 'dt ntdll!_PEB @$peb ImageBaseAddress Ldr ProcessHeap'
$startupRegisters = @('r x0','r x1','r x2','r x3','r lr')
$ecContextReads = @('dd @x0+0x30 L1','dq @x0+0x80 L1','dq @x0+0xf8 L1')
$markerRva = (& $probe --loader-marker-rva).Trim()
if ($LASTEXITCODE -ne 0 -or $markerRva -notmatch '^[a-f0-9]+$') { throw 'Invalid fixture marker RVA' }
$markerAddress = 'poi(@$peb+0x10)+0x' + $markerRva
# The remap launcher has already mapped the same fixture at its linker base.
# Change the saved startup entry only if it still agrees with the original view.
$remapContext = @(
    '.if (@$t9 == 4) { .if (poi(@x0+0x80) == @$exentry) { r @$t2 = (@$exentry - poi(@$peb+0x10)); eq @$peb+0x10 0x170000000; eq @x0+0x80 (0x170000000+@$t2); .echo LOADER_REMAP_CONTEXT_SELECTED } }'
)
function Get-MarkerCommand([int]$Case, [string]$Field) {
    '.if (@$t9 == ' + $Case + ') { .if (poi(' + $Field +
        ') == @$exentry) { eq ' + $Field + ' (' + $markerAddress +
        '); .echo LOADER_CONTEXT_MARKER_SELECTED } }'
}
[IO.File]::WriteAllLines($entryCommands,([string[]](@(
    '.echo LOADER_TRACE_NATIVE_ENTRY'
    'r pc'
    'r @$t0 = @x0'
    'kv 8'
    $pebFields
    '? @$exentry'
    'db ntdll+0x{0:x} L8' -f $exportEntry
    'uf @pc'
) + $startupRegisters + @(
    '.echo CONTEXT_AT_THUNK_ARM64_FLAGS_X0_PC'
    'dd @$t0 L1'
    'dq @$t0+0x8 L1'
    'dq @$t0+0x108 L1'
    '.echo CONTEXT_AT_THUNK_AMD64_FLAGS_RCX_RIP'
    'dd @$t0+0x30 L1'
    'dq @$t0+0x80 L1'
    'dq @$t0+0xf8 L1'
    (Get-MarkerCommand 1 '@$t0+0x8')
) + $dispatchReads + 'g')))
[IO.File]::WriteAllLines($convertedCommands,([string[]](@(
    '.echo LOADER_TRACE_AFTER_CONTEXT_CONVERSION'
    'kv 8'
    $pebFields
    'r @$t1 = @x0'
) + $startupRegisters + '.echo CONTEXT_AFTER_CONVERSION_AMD64_FLAGS_RCX_RIP' +
    $ecContextReads + (Get-MarkerCommand 2 '@x0+0x80') + $remapContext + $dispatchReads + 'g')))
[IO.File]::WriteAllLines($initializeCommands,([string[]](@(
    '.echo LOADER_TRACE_INITIALIZE_PROCESS'
    'kv 8'
    $pebFields
    'u @pc L24'
    'ub @lr L12'
    '.if (@$t9 == 4) { .if (poi(@x0+0x80) == (0x170000000+@$t2)) { .echo LOADER_REMAP_CONTEXT_PRESERVED } }'
) + $startupRegisters + '.echo CONTEXT_AT_INITIALIZE_AMD64_FLAGS_RCX_RIP' +
    $ecContextReads + $dispatchReads + 'g')))
[IO.File]::WriteAllLines($initialBreakCommands,([string[]](@(
    '.echo LOADER_TRACE_STATIC_IMPORTS_MAPPED'
    'kv 8'
    $pebFields
    (Get-MarkerCommand 3 '@$t1+0x80')
) + $dispatchReads + 'g')))
$startLines = @(
    # CDB initially reports the only child as image<base>, before resolving its name.
    # .effmach must run on a separate line, so do not flatten the script.
    ('sxe -c "$$<{0}" cpr' -f $childCommands.Replace('\','/'))
    'sxd ibp'
    'g'
)
[IO.File]::WriteAllLines($childCommands,@(
    '.echo LOADER_TRACE_CREATE'
    '.lastevent'
    # The debugger has only registered the main image at the create event.
    ('sxe -c "$$<{0}" ld:ntdll.dll' -f $moduleCommands.Replace('\','/'))
    'g'
))
[IO.File]::WriteAllLines($moduleCommands,@(
    '.echo LOADER_TRACE_NTDLL_LOAD'
    '.lastevent'
    '.effmach arm64'
    '.reload /f ntdll.dll'
    'lmf m ntdll*'
    'x ntdll!*LdrInitializeThunk*'
    $pebFields
    ('bp0 /1 ntdll+0x{0:x} "$$<{1}"' -f $nativeEntry,$entryCommands.Replace('\','/'))
    ('bp1 /1 ntdll+0x{0:x} "$$<{1}"' -f $initializeProcess,$initializeCommands.Replace('\','/'))
    ('bp2 /1 ntdll+0x{0:x} ".echo LOADER_TRACE_CLASSIC_ENTRY; kv 8; g"' -f $classicEntry)
    ('bp3 /1 ntdll+0x{0:x} "$$<{1}"' -f $afterConversion,$convertedCommands.Replace('\','/'))
    ('sxe -c "$$<{0}" ibp' -f $initialBreakCommands.Replace('\','/'))
    'sxe -c ".echo LOADER_TRACE_FIXTURE_DLL_MAPPED; .lastevent; g" ld:msys-2.0.dll'
    $timingSetup
    'bl'
    'g'
))
$scenarios = @(
    @{ Name = 'raw'; Marker = 0; Command = @($env:ComSpec,'/d','/c',$probe,'--startup-entries') }
    @{ Name = 'prepared'; Marker = 0; Command = @($shim,'--terminal=inherit','--',$probe,'--startup-entries') }
    @{ Name = 'native-context'; Marker = 1; Command = @($env:ComSpec,'/d','/c',$probe,'--startup-entries') }
    @{ Name = 'converted-context'; Marker = 2; Command = @($env:ComSpec,'/d','/c',$probe,'--startup-entries') }
    @{ Name = 'after-imports-context'; Marker = 3; Command = @($env:ComSpec,'/d','/c',$probe,'--startup-entries') }
    @{ Name = 'relocation-baseline'; Marker = 0; Relocation = $true; Command = @($remap,'baseline') }
    @{ Name = 'relocation-remapped'; Marker = 4; Relocation = $true; Command = @($remap,'mapped') }
)
if ($Msys2Root) {
    $scenarios += @{ Name = 'msys2-timing'; Marker = 5; Timing = $true;
        Command = @($env:ComSpec,'/d','/c',$runtime.Bash,'--noprofile','--norc','-c','exit 37') }
}
$missing = @()
foreach ($scenario in $scenarios) {
    [IO.File]::WriteAllLines($startCommands,([string[]](@('r @$t9 = ' + $scenario.Marker) + $startLines)))
    $arguments = @('-o','-G','-y',"srv*$symbols*https://msdl.microsoft.com/download/symbols",
        '-cf',$startCommands) + $scenario.Command
    if ($scenario.Timing) {
        # Keep the debugger's transcript even if the target stops responding.
        $arguments = @('-logo',(Join-Path $EvidenceDirectory 'msys2-timing.cdb.log')) + $arguments
    }
    $result = Invoke-TestProcess (New-TestProcessInfo $debugger $arguments $state) 90000
    Save-TestOutput $result $EvidenceDirectory ("arm64-loader-" + $scenario.Name)
    Write-Output ("Loader trace $($scenario.Name) exit=$($result.ExitCode)")
    Write-Output $result.Output
    Write-Output $result.Error
    if ($result.Output -notmatch '(?m)^LOADER_TRACE_NATIVE_ENTRY\s*$' -or
        $result.Output -notmatch '(?m)^LOADER_TRACE_AFTER_CONTEXT_CONVERSION\s*$' -or
        $result.Output -notmatch '(?m)^LOADER_TRACE_INITIALIZE_PROCESS\s*$') {
        $missing += $scenario.Name
    } elseif ($scenario.Timing) {
        $milestones = @('EMULATOR_DLL_MAPPED','FIRST_EMULATOR_CALL','FIRST_EMULATOR_RETURN',
                        'RUNTIME_DLL_MAPPED','RUNTIME_DIRECTORY_IPC')
        $observed = foreach ($match in [regex]::Matches($result.Output,'(?m)^LOADER_TIMING_([A-Z_]+)\r?$')) {
            $match.Groups[1].Value
        }
        $absent = @($milestones | Where-Object { $_ -notin $observed })
        if ($result.ExitCode -ne 37 -or $absent.Count) {
            $missing += $scenario.Name
            Write-Output "Timing milestones missing: $($absent -join ', ')"
        }
        Write-Output "MSYS2 startup order: $($observed -join ' -> ')"
    } elseif ($scenario.Relocation) {
        $image = [regex]::Match($result.Output, '(?m)^IMPORT-NAME-MATCH marker=7 hooks=[a-f0-9]+ base=([a-f0-9]+) pc-base=([a-f0-9]+)\s*$')
        if (!$image.Success -or $result.ExitCode -ne 0 -or
            $result.Output -notmatch '(?m)^LOADER_TRACE_FIXTURE_DLL_MAPPED\s*$') {
            $missing += $scenario.Name
            continue
        }
        $base = [Convert]::ToUInt64($image.Groups[1].Value,16)
        $pcBase = [Convert]::ToUInt64($image.Groups[2].Value,16)
        $validBase = $base -eq $pcBase -and $base -ne 0
        if ($scenario.Marker) {
            $validBase = $validBase -and $base -eq 0x170000000 -and
                $result.Output -match '(?m)^LOADER_REMAP_VIEW base=0*170000000\s*$' -and
                $result.Output -match '(?m)^LOADER_REMAP_CONTEXT_SELECTED\s*$' -and
                $result.Output -match '(?m)^LOADER_REMAP_CONTEXT_PRESERVED\s*$'
        } else {
            $validBase = $validBase -and $base -ne 0x170000000
        }
        if (!$validBase) { $missing += $scenario.Name }
    } elseif (!$scenario.Marker -and ($result.ExitCode -ne 0 -or
        $result.Output -notmatch '(?m)^NtCreateUserProcess=[a-f0-9]+\s*$')) {
        $missing += $scenario.Name
    } elseif ($scenario.Marker) {
        $entered = $result.Output -match '(?m)^LOADER-EXPERIMENT-AMD64-ENTRY\s*$'
        if ($result.ExitCode -ne 37 -or !$entered -or
            $result.Output -notmatch '(?m)^LOADER_CONTEXT_MARKER_SELECTED\s*$') { $missing += $scenario.Name }
        Write-Output ('Context result {0} entered-amd64-marker={1}' -f $scenario.Name,$entered)
    }
}
if ($missing) { throw "Missing loader trace milestones: $($missing -join ', ')" }
