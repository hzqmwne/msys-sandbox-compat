#requires -Version 5.1
param([string]$BinaryDirectory = (Join-Path (Split-Path $PSScriptRoot -Parent) 'build/bin'))
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'common.ps1')

$root = Split-Path $PSScriptRoot -Parent
$state = Join-Path $root ('unused/runtime/psec-run/' + [guid]::NewGuid())
New-Item -ItemType Directory -Force $state,(Join-Path $state 'tmp'),(Join-Path $state 'home') | Out-Null
$fixtures = Get-TestFixtureDirectory $BinaryDirectory
$launcher = Get-PsecLauncher $BinaryDirectory
$probe = Join-Path $fixtures 'native-probe.exe'
$allowed = Join-Path $state 'allowed.txt'
$denied = Join-Path $state 'ungranted-psec-trace-sample.txt'
$log = Join-Path $state 'launcher.log'
$etl = Join-Path $state 'capture sample.etl'
[IO.File]::WriteAllText($allowed, 'allowed')
[IO.File]::WriteAllText($denied, 'ungranted')
$policy = Join-Path $state 'policy.json'
Write-TestJson $policy @{filesystem=@{readonlyPaths=@($env:SystemRoot,$fixtures,$allowed)}}
$command = @('--',$probe,'--file-access',$allowed,$denied)
$policyArg = "--policy=$policy"
$expected = 'allowed-read-error=0 denied-read-error=5'

$baseline = Invoke-TestProcess (New-TestProcessInfo $launcher (@($policyArg) + $command) $state)
if ($baseline.ExitCode -ne 37 -or $baseline.Output.Trim() -cne $expected -or $baseline.Error) {
    throw "Default PSEC launch changed the workload's output or exit code: $($baseline | Out-String)"
}
$info = Invoke-TestProcess (New-TestProcessInfo $launcher (@($policyArg,'--log-level=info') + $command) $state)
if ($info.ExitCode -ne 37 -or $info.Output -cne $baseline.Output -or
    $info.Error -notmatch '\[PSEC\] native contract=1\.0\b' -or $info.Error -notmatch '\[PSEC\] exit=37\b') {
    throw "Expected startup and exit diagnostics on stderr: $($info | Out-String)"
}
$logOptions = @('--log-level=info',"--log-file=$log")
[IO.File]::WriteAllText($log, "previous log line`n")
$fileLog = Invoke-TestProcess (New-TestProcessInfo $launcher (@($policyArg) + $logOptions + $command) $state)
$messages = [IO.File]::ReadAllText($log)
if ($fileLog.ExitCode -ne 37 -or $fileLog.Output -cne $baseline.Output -or $fileLog.Error -or
    $messages -notmatch '^previous log line\r?\n' -or
    $messages -notmatch '\[PSEC\] native contract=1\.0\b' -or $messages -notmatch '\[PSEC\] exit=37\b') {
    throw "Expected diagnostics to append to the log file: $($fileLog | Out-String)"
}
Write-Output 'PSEC-LOG-PASS: default stream transparency, stderr diagnostics, and append-only file diagnostics'

$extraPolicy = Join-Path $state 'extra.json'
$extraArg = "--policy=$extraPolicy"
$extra = @{
    extension=@{ignoredValue='do-not-print'}
    "line`nbreak"=$true
    filesystem=@{readonlyPaths=@($env:SystemRoot,$fixtures,$allowed); unknown=$denied}
    processContainer=@{filesystem=@{unexpected=$true}}
    network=@{
        ingress=@{extra=$true}
        egress=@{allow=@(@{unrecognized=$true},@{ports=@(@{typo=443})},@{to=@(@{typo='invalid'})})}
    }
}
Write-TestJson $extraPolicy $extra 9
$fields = @('policy.extension','policy.line\nbreak','policy.filesystem.unknown',
    'policy.processContainer.filesystem.unexpected','policy.network.ingress.extra',
    'policy.network.egress.allow[0].unrecognized','policy.network.egress.allow[1].ports[0].typo',
    'policy.network.egress.allow[2].to[0].typo')
foreach ($withLog in $false,$true) {
    $options = @($extraArg)
    if ($withLog) { $options += $logOptions }
    $result = Invoke-TestProcess (New-TestProcessInfo $launcher ($options + $command) $state)
    $lines = @($result.Error.TrimEnd() -split '\r?\n')
    if ($result.ExitCode -ne 37 -or $result.Output -cne $baseline.Output -or $lines.Count -ne $fields.Count) {
        throw "Unexpected policy warning results: $($result | Out-String)"
    }
    foreach ($field in $fields) {
        if ($lines -cnotcontains "[PSEC warning] ignoring unknown field $field") {
            throw "Missing policy warning for $field"
        }
    }
}

# The existing incompatibility with host loopback distinguishes a retained
# endpoint rule from a skipped unknown-only item before PSEC initialization.
$extra.network.ingress = @{hostLoopback='allow'}
$validate = @($extraArg,'--log-level=error') + $command
Write-TestJson $extraPolicy $extra 9
$result = Invoke-TestProcess (New-TestProcessInfo $launcher $validate $state)
if ($result.ExitCode -ne 37 -and !($result.ExitCode -eq 1 -and
    $result.Error -match 'requested PSEC contract is unavailable|PSEC network ingress unavailable')) {
    throw "Unknown-only entries must not become wildcard rules: $($result | Out-String)"
}
$extra.network.egress.allow += @{ports=@(@{protocol='tcp';port=443;extension=1});extension=2}
Write-TestJson $extraPolicy $extra 9
$result = Invoke-TestProcess (New-TestProcessInfo $launcher $validate $state)
if ($result.ExitCode -ne 1 -or $result.Output -or
    $result.Error -notmatch 'allow\[3\]\.extension' -or
    $result.Error -notmatch 'allow\[3\]\.ports\[0\]\.extension' -or
    $result.Error -notmatch 'cannot be combined with egress rules') {
    throw "A mixed endpoint rule must retain known fields: $($result | Out-String)"
}
$extra.network.egress.allow = @(@{})
Write-TestJson $extraPolicy $extra 9
$result = Invoke-TestProcess (New-TestProcessInfo $launcher $validate $state)
if ($result.ExitCode -ne 1 -or $result.Error -notmatch 'cannot be combined with egress rules') {
    throw 'An explicitly empty endpoint rule must retain its original meaning'
}
$extra.network.egress.allow = @(@{ports=@(@{port=65536;extension='ignored'})})
Write-TestJson $extraPolicy $extra 9
$result = Invoke-TestProcess (New-TestProcessInfo $launcher $validate $state)
if ($result.ExitCode -ne 1 -or $result.Output -or
    $result.Error -notmatch 'allow\[0\]\.ports\[0\]\.extension' -or
    $result.Error -notmatch 'network port must be an integer') {
    throw "Known port validation must remain strict: $($result | Out-String)"
}
Write-Output 'PSEC-FIELDS-PASS: unknown fields warned on stderr, known fields validated'

$captureArgs = @($policyArg,"--psec-trace=$(Split-Path -Leaf $etl)") + $command
$captured = Invoke-TestProcess (New-TestProcessInfo $launcher $captureArgs $state)
if ($captured.ExitCode -eq 1 -and !$captured.Output -and !(Test-Path -LiteralPath $etl) -and
    $captured.Error -match '\[PSEC error\] native PSEC Learning Mode trace exports unavailable') {
    Write-Output 'PSEC-TRACE-UNAVAILABLE: capture rejected before workload startup'
    return
}
if ($captured.ExitCode -ne 37 -or $captured.Output -cne $baseline.Output -or $captured.Error -or
    !(Test-Path -LiteralPath $etl -PathType Leaf)) {
    throw "Expected native capture to save an ETL without changing workload results: $($captured | Out-String)"
}
$events = @(Get-WinEvent -Path $etl -Oldest)
$sample = Split-Path -Leaf $denied
if (!($events | Where-Object { $_.ToXml().Contains($sample) } | Select-Object -First 1)) {
    throw "PSEC ETL did not contain an event for $sample"
}

$hash = (Get-FileHash -LiteralPath $etl).Hash
$conflict = Invoke-TestProcess (New-TestProcessInfo $launcher $captureArgs $state)
if ($conflict.ExitCode -ne 1 -or $conflict.Output -or $conflict.Error -notmatch 'PSEC trace output already exists' -or
    (Get-FileHash -LiteralPath $etl).Hash -ne $hash) {
    throw "An occupied ETL destination must reject the launch and preserve the existing file"
}
$sameFileOptions = @("--psec-trace=$etl",'--log-level=info',"--log-file=$etl")
$sameFile = Invoke-TestProcess (New-TestProcessInfo $launcher (@($policyArg) + $sameFileOptions + $command) $state)
if ($sameFile.ExitCode -ne 1 -or $sameFile.Output -or $sameFile.Error -notmatch 'must use different files' -or
    (Get-FileHash -LiteralPath $etl).Hash -ne $hash) {
    throw "Using the ETL as the launcher log must preserve the existing file"
}

$lateEtl = Join-Path $state 'late conflict.etl'
$pipeProbe = Join-Path $fixtures 'stdio-probe.exe'
$lateArgs = @($policyArg,"--psec-trace=$lateEtl") + $logOptions + @('--',$pipeProbe,'--pipe-close')
$process = [Diagnostics.Process]::Start((New-TestProcessInfo $launcher $lateArgs $state))
try {
    $stderr = $process.StandardError.ReadToEndAsync()
    $ready = $process.StandardOutput.ReadLineAsync()
    if (!$ready.Wait(10000) -or $ready.GetAwaiter().GetResult() -cne 'PIPE-READY') {
        throw "PSEC workload did not start for the late ETL conflict test"
    }
    [IO.File]::WriteAllText($lateEtl, 'keep this file')
    $process.StandardOutput.Close()
    if (!$process.WaitForExit(10000) -or !$stderr.Wait(5000) -or $process.ExitCode -ne 1 -or
        $stderr.GetAwaiter().GetResult().Trim() -cne 'PIPE-CLOSED') {
        throw "Expected ETL publication failure with the workload's stderr separate"
    }
} finally {
    Stop-TestProcess $process
    $process.Dispose()
}
$messages = [IO.File]::ReadAllText($log)
$source = [regex]::Match($messages, '\[PSEC\] trace sources=(access(?:,network)?)').Groups[1].Value
if (!$source -or $messages -notmatch '\[PSEC error\] publish PSEC ETL: Win32 \d+ \(workload exit=37\)' -or
    [IO.File]::ReadAllText($lateEtl) -cne 'keep this file' -or
    (Get-ChildItem -LiteralPath $state -Directory -Filter '.psec-trace-*')) {
    throw "ETL publication failure must preserve the destination, report the workload exit, and clean up staging"
}
Write-Output "PSEC-TRACE-PASS: sources=$source, denied file captured, exit 37 preserved, output conflicts handled"
