#requires -Version 5.1
param([Parameter(Mandatory)][string]$Root,
      [ValidateSet('GitBash','Cygwin')][string[]]$Runtimes = @('GitBash','Cygwin'),
      [string]$GitReleaseTag = 'v2.56.0.windows.4',
      [string]$GitReleaseSha256 = 'b1f3e52216e2ed6882d1bebfd4d3fdf319bec40d2edbbf9fd26ec4fd3fce7ed1',
      [ValidateSet('3.6.10-1','3.6.12-1')][string]$CygwinVersion = '3.6.12-1')
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot '../common.ps1')

$Root = [IO.Path]::GetFullPath($Root)
New-Item -ItemType Directory -Force $Root | Out-Null
$state = New-TestWorkDirectory 'setup' $Root

if ($Runtimes -contains 'GitBash') {
    $archive = Join-Path $state 'PortableGit.exe'
    if ($GitReleaseTag -notmatch '^v(\d+\.\d+\.\d+(?:-rc\d+)?)\.windows\.(\d+)$') {
        throw 'Expected an upstream Git for Windows tag'
    }
    $version = $Matches[1]
    if ($Matches[2] -ne '1') { $version += '.' + $Matches[2] }
    if ($GitReleaseSha256 -notmatch '^[a-fA-F0-9]{64}$') { throw 'Expected the published SHA-256' }
    $url = "https://github.com/git-for-windows/git/releases/download/$GitReleaseTag/PortableGit-$version-64-bit.7z.exe"
    Invoke-WebRequest -UseBasicParsing -Uri $url -OutFile $archive
    if ((Get-FileHash -LiteralPath $archive -Algorithm SHA256).Hash -ne $GitReleaseSha256) {
        throw 'PortableGit SHA256 mismatch'
    }
    $destination = Join-Path $Root 'git'
    $sevenZip = (Get-Command 7z.exe -ErrorAction SilentlyContinue).Source
    if (!$sevenZip) { $sevenZip = Join-Path $env:ProgramFiles '7-Zip/7z.exe' }
    $result = Invoke-TestProcess (New-TestProcessInfo $sevenZip @('x','-y',"-o$destination",$archive) $state) 240000
    if ($result.ExitCode -ne 0) { throw "PortableGit extraction failed: $($result | Out-String)" }
    Get-TestRuntime $destination | Out-Null
}

if ($Runtimes -contains 'Cygwin') {
    $setup = Join-Path $state 'cygwin-setup.exe'
    Invoke-WebRequest -UseBasicParsing -Uri 'https://cygwin.com/setup-x86_64.exe' -OutFile $setup
    $signature = Get-AuthenticodeSignature -LiteralPath $setup
    if ($signature.Status -ne 'Valid' -or $signature.SignerCertificate.GetNameInfo('SimpleName',$false) -ne 'Jon Turney') {
        throw 'Cygwin setup Authenticode verification failed'
    }
    $destination = Join-Path $Root 'cygwin'
    $options = @('--quiet-mode','hidden','--no-admin','--no-shortcuts','--no-replaceonreboot',
        '--only-site','--site','https://cygwin.mirror.constant.com/','--root',$destination,
        '--local-package-dir',$state,'--packages',"cygwin=$CygwinVersion,perl")
    $process = Start-Process -FilePath $setup -ArgumentList (ConvertTo-WindowsCommandLine $options) `
        -WindowStyle Hidden -PassThru
    try {
        if (!$process.WaitForExit(600000)) { throw 'Cygwin setup timed out' }
        if ($process.ExitCode -ne 0) {
            $log = Join-Path $destination 'var/log/setup.log'
            if (Test-Path -LiteralPath $log) { Get-Content -LiteralPath $log -Tail 30 }
            throw "Cygwin setup exit code $($process.ExitCode)"
        }
    } finally {
        Stop-TestProcess $process
        $process.Dispose()
    }
    $runtime = Get-TestRuntime $destination
    $version = Invoke-TestProcess (New-TestProcessInfo (Join-Path $runtime.Bin 'cygcheck.exe') @('-c','cygwin') $state)
    $expected = '(?m)^cygwin\s+' + [regex]::Escape($CygwinVersion) + '\s+OK\s*$'
    if ($version.ExitCode -or $version.Output -notmatch $expected) {
        throw "Expected Cygwin $($CygwinVersion): $($version.Output) $($version.Error)"
    }
    if (!(Test-Path -LiteralPath (Join-Path $runtime.Bin 'perl.exe') -PathType Leaf)) {
        throw 'Cygwin setup did not install Perl'
    }
}
