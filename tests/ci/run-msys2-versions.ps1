#requires -Version 5.1
param([Parameter(Mandatory)][string]$PackageDirectory,
      [Parameter(Mandatory)][string]$BinaryDirectory,
      [Parameter(Mandatory)][string]$RuntimeRoot,
      [Parameter(Mandatory)][string]$WorkDirectory,
      [Parameter(Mandatory)][string]$EvidenceDirectory,
      [switch]$Psec)
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot '../common.ps1')
$tests = Join-Path $PSScriptRoot '..'
$package = (Resolve-Path -LiteralPath $PackageDirectory).Path
$binaries = (Resolve-Path -LiteralPath $BinaryDirectory).Path
$runtime = Get-TestRuntime $RuntimeRoot
$version = (& (Join-Path $package 'bin/msys-sandbox-compat-shim.exe') --version).Trim()
if ($LASTEXITCODE) { throw 'Cannot read the packaged shim version' }

foreach ($entry in @(@{Version='3.6.10-7'; DynamicBase=$false},@{Version='3.6.12-1'; DynamicBase=$true})) {
    $name = $entry.Version
    $state = New-TestWorkDirectory "msys-runtime-$name" $WorkDirectory
    $destination = Join-Path $state 'msys64'
    $archive = Join-Path $state "msys2-runtime-$name-x86_64.pkg.tar.zst"
    $uri = 'https://repo.msys2.org/msys/x86_64/' + (Split-Path $archive -Leaf)
    Invoke-WebRequest -UseBasicParsing -Uri $uri -OutFile $archive
    Invoke-WebRequest -UseBasicParsing -Uri ($uri+'.sig') -OutFile ($archive+'.sig')
    $verifyScript = 'set -e; export PATH=/usr/bin:/bin GNUPGHOME="$PWD"; ' +
        'gpg --batch --dearmor --output ./msys2-keyring.gpg /usr/share/pacman/keyrings/msys2.gpg; ' +
        'exec gpgv --keyring "$PWD/msys2-keyring.gpg" "$1" "$2"'
    $verify = Invoke-TestProcess (New-TestProcessInfo $runtime.Bash @('--noprofile','--norc','-c',
        $verifyScript,'verify-package',
        ($archive+'.sig').Replace('\','/'),$archive.Replace('\','/')) $state)
    if ($verify.ExitCode) { throw "Package signature verification failed for ${name}: $($verify.Error)" }

    # The same installed Bash, Perl and tools exercise each signed DLL package.
    $robocopy = Join-Path $env:SystemRoot 'System32/robocopy.exe'
    $copy = Invoke-TestProcess (New-TestProcessInfo $robocopy @($runtime.Root,$destination,'/E',
        '/COPY:DAT','/DCOPY:DA','/SL','/SJ','/R:0','/W:0','/NFL','/NDL','/NJH','/NJS') $state) 240000
    if ($copy.ExitCode -ge 8) { throw "Failed to stage MSYS2 ${name}: $($copy.Output) $($copy.Error)" }
    & tar.exe -xf $archive -C $destination usr/bin/msys-2.0.dll
    if ($LASTEXITCODE) { throw "Failed to extract MSYS2 runtime $name" }
    $candidate = Get-TestRuntime $destination
    $reader = [IO.BinaryReader]::new([IO.File]::OpenRead($candidate.Dll))
    try {
        $reader.BaseStream.Position = 0x3c
        $pe = $reader.ReadUInt32()
        $reader.BaseStream.Position = $pe
        if ($reader.ReadUInt32() -ne 0x4550 -or $reader.ReadUInt16() -ne 0x8664) { throw 'Expected an AMD64 image' }
        $reader.BaseStream.Position = $pe + 24 + 70
        $dynamicBase = ($reader.ReadUInt16() -band 0x40) -ne 0
    } finally {
        $reader.Dispose()
    }
    if ($dynamicBase -ne $entry.DynamicBase) { throw "Unexpected DYNAMIC_BASE on MSYS2 runtime $name" }
    Write-Output "MSYS2 runtime $name DYNAMIC_BASE=$dynamicBase SHA256=$((Get-FileHash -LiteralPath $candidate.Dll).Hash)"
    & (Join-Path $tests 'release.ps1') -PackageDirectory $package -Version $version -RuntimeOnly -Fork -Direct -CompareRaw `
        -RuntimeRoot $destination -WorkDirectory $WorkDirectory -EvidenceDirectory (Join-Path $EvidenceDirectory "$name-ordinary")
    & (Join-Path $tests 'process-chain.ps1') -BinaryDirectory $binaries -RuntimeRoot $destination `
        -Environment WriteRestricted -NativeRelay -CompareRaw -WorkDirectory $WorkDirectory `
        -PackagedShim (Join-Path $package 'bin/msys-sandbox-compat-shim.exe') `
        -EvidenceDirectory (Join-Path $EvidenceDirectory "$name-writerestricted")
    if ($Psec) {
        $arguments = @{PackageDirectory=$package; Version=$version; RuntimeRoot=$destination;
            WorkDirectory=$WorkDirectory; EvidenceDirectory=(Join-Path $EvidenceDirectory "$name-psec");
            RuntimeOnly=$true; Fork=$true; Direct=$true; CompareRaw=$true; Psec=$true}
        & (Join-Path $tests 'release.ps1') @arguments
    }
}
