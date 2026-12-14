. (Join-Path $PSScriptRoot '../tools/windows-command-line.ps1')

function Write-TestJson([string]$Path, $Value, [int]$Depth = 4) {
    [IO.File]::WriteAllText($Path, (ConvertTo-Json -InputObject $Value -Depth $Depth))
}

# Product, fixture and tool outputs share the same CMake build root.
function Get-TestFixtureDirectory([string]$BinaryDirectory) {
    return Join-Path (Split-Path $BinaryDirectory -Parent) 'tests\bin'
}
function Get-PsecLauncher([string]$BinaryDirectory) {
    return Join-Path (Split-Path $BinaryDirectory -Parent) 'tools\psec-run.exe'
}

function Get-TestRuntime([string]$Root) {
    $Root = (Resolve-Path -LiteralPath $Root).Path
    $bin = Join-Path $Root 'bin'
    $dll = Join-Path $bin 'cygwin1.dll'
    $kind = 'cygwin'
    if (!(Test-Path -LiteralPath $dll -PathType Leaf)) {
        $bin = Join-Path $Root 'usr\bin'
        $dll = Join-Path $bin 'msys-2.0.dll'
        $kind = 'msys'
    }
    $bash = Join-Path $bin 'bash.exe'
    if (!(Test-Path -LiteralPath $dll -PathType Leaf) -or !(Test-Path -LiteralPath $bash -PathType Leaf)) {
        throw "No supported runtime and Bash under $Root"
    }
    return [pscustomobject]@{Root=$Root; Bin=$bin; Dll=$dll; Bash=$bash; Kind=$kind}
}

function New-TestWorkDirectory([string]$Name, [string]$Parent) {
    $base = (New-Item -ItemType Directory -Force -Path $Parent).FullName
    $state = Join-Path $base ($Name + '-' + [guid]::NewGuid().ToString('N'))
    New-Item -ItemType Directory -Path $state,"$state/tmp","$state/home" | Out-Null
    return $state
}

# Keep absolute workload paths inside MSYS2. Only this case's private parent is writable.
function New-Msys2PsecState([string]$RuntimeRoot, [string]$Name) {
    $parent = Join-Path $RuntimeRoot ('psec-' + [guid]::NewGuid().ToString('N'))
    $state = Join-Path $parent $Name
    New-Item -ItemType Directory -Path $parent,$state,"$state/tmp","$state/home" | Out-Null
    return $state
}

# Shared process setup for the isolation integration suites.
function New-TestProcessInfo([string]$Program, [string[]]$Arguments, [string]$WorkingDirectory) {
    $info = [Diagnostics.ProcessStartInfo]::new($Program)
    $info.UseShellExecute = $false
    $info.CreateNoWindow = $true
    $info.RedirectStandardOutput = $true
    $info.RedirectStandardError = $true
    $info.WorkingDirectory = $WorkingDirectory
    $info.StandardOutputEncoding = [Text.Encoding]::UTF8
    $info.StandardErrorEncoding = [Text.Encoding]::UTF8
    $info.EnvironmentVariables['TEMP'] = Join-Path $WorkingDirectory 'tmp'
    $info.EnvironmentVariables['TMP'] = $info.EnvironmentVariables['TEMP']
    $info.EnvironmentVariables['HOME'] = Join-Path $WorkingDirectory 'home'
    $info.Arguments = ConvertTo-WindowsCommandLine $Arguments
    return $info
}

function Stop-TestProcess([Diagnostics.Process]$Process) {
    if ($Process.HasExited) { return }
    if ($PSVersionTable.PSEdition -eq 'Desktop') {
        $taskkill = Join-Path $env:SystemRoot 'System32/taskkill.exe'
        $ErrorActionPreference = 'Continue'
        & $taskkill /PID $Process.Id /T /F 2>$null | Out-Null
        if ($LASTEXITCODE -ne 0 -and !$Process.HasExited) { $Process.Kill() }
    } else {
        $Process.Kill($true)
    }
}

function Invoke-TestProcess([Diagnostics.ProcessStartInfo]$Info, [int]$Timeout=60000,
                            [switch]$CaptureTimeout) {
    $process = [Diagnostics.Process]::Start($Info)
    try {
        if ($CaptureTimeout) {
            # A surviving descendant can hold a pipe open after the launcher exits.
            $outBuffer = [IO.MemoryStream]::new()
            $errBuffer = [IO.MemoryStream]::new()
            $outTask = $process.StandardOutput.BaseStream.CopyToAsync($outBuffer)
            $errTask = $process.StandardError.BaseStream.CopyToAsync($errBuffer)
            $exited = $process.WaitForExit($Timeout)
            if (!$exited) { Stop-TestProcess $process }
            $drained = [Threading.Tasks.Task]::WaitAll([Threading.Tasks.Task[]]@($outTask,$errTask), 5000)
            return [pscustomobject]@{
                ExitCode = if ($exited) { $process.ExitCode } else { $null }
                TimedOut = !$exited
                OutputComplete = $drained
                Output = [Text.Encoding]::UTF8.GetString($outBuffer.ToArray())
                Error = [Text.Encoding]::UTF8.GetString($errBuffer.ToArray())
            }
        }
        $stdout = $process.StandardOutput.ReadToEndAsync()
        $stderr = $process.StandardError.ReadToEndAsync()
        if (!$process.WaitForExit($Timeout)) { throw "Timeout running $($Info.FileName)" }
        return [pscustomobject]@{
            ExitCode = $process.ExitCode
            Output = $stdout.GetAwaiter().GetResult()
            Error = $stderr.GetAwaiter().GetResult()
        }
    } finally {
        Stop-TestProcess $process
        $process.Dispose()
    }
}

function Get-TestPsecContract([string]$Launcher, [string]$WorkDirectory) {
    $state = New-TestWorkDirectory 'psec-contract' $WorkDirectory
    $policy = Join-Path $state 'policy.json'
    $cmd = Join-Path $env:SystemRoot 'System32/cmd.exe'
    [IO.File]::WriteAllLines((Join-Path $state 'contract.cmd'), @('@echo off','exit /b 37'))
    Write-TestJson $policy @{filesystem=@{readonlyPaths=@($env:SystemRoot); readwritePaths=@($state)}}
    foreach ($contract in '1.1','1.0') {
        $arguments = @("--policy=$policy","--psec-version=$contract",'--log-level=info','--',$cmd,'/d','/c','contract.cmd')
        $result = Invoke-TestProcess (New-TestProcessInfo $Launcher $arguments $state) 30000
        if ($result.ExitCode -eq 37 -and (Test-PsecContractLog $result $contract)) {
            Write-Host "Using native PSEC $contract"
            return $contract
        }
        if ($contract -eq '1.1' -and $result.Error -match 'requested PSEC contract is unavailable') {
            Write-Host 'Native PSEC 1.1 is unavailable on this host. Trying 1.0.'
            continue
        }
        throw "Native PSEC $contract probe failed (exit $($result.ExitCode)): $($result.Error)"
    }
}

function Test-PsecContractLog($Result, [string]$Contract) {
    return $Result.Error -match ('(?m)^\[PSEC\] native contract=' + [regex]::Escape($Contract) + ' ')
}

function Save-TestOutput($Result, [string]$Directory, [string]$Name) {
    [IO.File]::WriteAllText((Join-Path $Directory "$Name.stdout.txt"), $Result.Output)
    [IO.File]::WriteAllText((Join-Path $Directory "$Name.stderr.txt"), $Result.Error)
}

# This stages only test files; the test runner establishes their initial ACLs.
# Production launchers never use this fixture setup.
function Initialize-RestrictedTestFiles([string]$BinaryDirectory, [string]$WorkingDirectory, [string]$PackagedShim) {
    $readonly = Join-Path $WorkingDirectory 'readonly'
    New-Item -ItemType Directory -Force $readonly | Out-Null
    [IO.File]::WriteAllText((Join-Path $WorkingDirectory '.restricted-fixture'),'test-only')
    if ($PackagedShim) {
        Copy-Item -LiteralPath $PackagedShim -Destination (Join-Path $readonly 'msys-sandbox-compat.exe')
    } else {
        foreach ($name in 'msys-sandbox-compat.exe','msys-sandbox-compat-agent.dll') {
            Copy-Item -LiteralPath (Join-Path $BinaryDirectory $name) -Destination $readonly
        }
    }
    $fixtures = Get-TestFixtureDirectory $BinaryDirectory
    foreach ($name in @('native-bridge.exe','restricted-run.exe')) {
        Copy-Item -LiteralPath (Join-Path $fixtures $name) -Destination $readonly
    }
    Copy-Item -LiteralPath (Join-Path $PSScriptRoot 'fixtures\fork.pl') -Destination $readonly
    return $readonly
}
