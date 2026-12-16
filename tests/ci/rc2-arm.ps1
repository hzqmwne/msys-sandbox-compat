#requires -Version 5.1
param([string]$GitRoot,[string]$Work,[string]$Tools='build/tools')
$ErrorActionPreference='Stop'
. "$PSScriptRoot/../common.ps1"
$GitRoot=(Resolve-Path -LiteralPath $GitRoot).Path
$Tools=(Resolve-Path -LiteralPath $Tools).Path
$bin="$GitRoot\usr\bin"
$shm="$GitRoot\dev\shm"
if ((Get-Item $shm).Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'Unexpected shm path' }
$ver=Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
"OS=$($ver.CurrentBuild).$($ver.UBR) MSYS=$((Get-Item "$bin\msys-2.0.dll").VersionInfo.FileVersion)"
$perl=@'
use strict;
use warnings;
use DynaLoader;
my $lib = DynaLoader::dl_load_file("./probe.dll",0) or die DynaLoader::dl_error();
my $fn = DynaLoader::dl_find_symbol($lib,"probe_ipc") or die DynaLoader::dl_error();
my $probe = DynaLoader::dl_install_xsub("main::probe_ipc",$fn,"./probe.dll");
$probe->();
my $ok=chdir("/c");
print "perl_chdir=",($ok ? "ok" : 0+$!),"\n";
'@
$script=@'
export PATH=/usr/bin:/bin
printf 'cwd=%s\n' "$PWD"
stat /c >/dev/null; echo stat=$?
(cd /c); echo cd=$?
mkdir -p "$PWD/absolute"; echo absolute=$?
mkdir -p relative; echo relative=$?
mkdir "$PWD/direct"; echo direct=$?
perl ./pair.pl; echo pair=$?
perl ./probe.pl; echo probe=$?
echo RC2-END
'@
$failed=0
foreach($case in 'host','base','readonly','enumerate','loop','shm','both'){
    $state=New-TestWorkDirectory $case $Work
    Copy-Item "$Tools/probe.dll" $state
    Copy-Item "$PSScriptRoot/msys2-socketpair.pl" "$state/pair.pl"
    [IO.File]::WriteAllText("$state/probe.pl",$perl.Replace([string][char]13,''))
    [IO.File]::WriteAllText("$state/check.sh",$script.Replace([string][char]13,''))
    $policy=@{filesystem=@{readonlyPaths=@($env:SystemRoot,$GitRoot,$Tools);readwritePaths=@($state)}}
    if($case -eq 'readonly'){$policy.filesystem.readonlyPaths+='C:\'}
    if($case -eq 'enumerate'){$policy.processContainer=@{filesystem=@{enumeratePaths=@('C:\')}}}
    if($case -in 'loop','both'){$policy.network=@{ingress=@{hostLoopback='allow'}}}
    if($case -in 'shm','both'){$policy.filesystem.readwritePaths+=$shm}
    $file="$Work/$case.json"
    Write-TestJson $file $policy 6
    $exe="$bin/bash.exe"
    $arguments=@('--noprofile','--norc','./check.sh')
    if($case -ne 'host'){
        $arguments=@("--policy=$file",'--psec-version=1.1','--log-level=info','--',$exe)+$arguments
        $exe="$Tools/psec-run.exe"
    }
    $info=New-TestProcessInfo $exe $arguments $state
    $info.EnvironmentVariables['PATH']="$bin;$env:SystemRoot\System32;$env:SystemRoot"
    $info.EnvironmentVariables['LC_ALL']='C'
    $result=Invoke-TestProcess $info 30000 -CaptureTimeout
    "=== $case exit=$($result.ExitCode) absolute=$(Test-Path "$state/absolute") relative=$(Test-Path "$state/relative") direct=$(Test-Path "$state/direct") ==="
    $result.Output
    $result.Error
    if($result.ExitCode -ne 0 -or $result.Output -notmatch 'RC2-END' -or
        $result.Output -notmatch 'root list=' -or $result.Output -notmatch 'perl_chdir=' -or
        $result.Output -notmatch 'close=0,0 unlink=0,0' -or $result.Output -notmatch 'pair=(0|13)\s'){
        $failed++
        continue
    }
    # Optional tracing can fail on Arm independently of the direct commands.
    if ($case -notin 'readonly','enumerate') { continue }
    $arguments[-1] = './trace.sh'
    [IO.File]::WriteAllText("$state/trace.sh",'export PATH=/usr/bin:/bin; MSYS2_ARG_CONV_EXCL=/c/ strace -o trace.txt /usr/bin/mkdir.exe -p "$PWD/traced"')
    $info.Arguments = ConvertTo-WindowsCommandLine $arguments
    $trace = Invoke-TestProcess $info 15000 -CaptureTimeout
    "optional trace: exit=$($trace.ExitCode) timeout=$($trace.TimedOut)"
    $trace.Error
    if(Test-Path "$state/trace.txt"){
        Select-String -Path "$state/trace.txt" -Pattern 'cwdstuff::set|chdir:|mkdir:|C0000022|seterrno' | Select-Object -First 24 | ForEach-Object Line
    }
}
if($failed){throw "Incomplete cases: $failed"}
