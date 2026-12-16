#requires -Version 5.1
param([Parameter(Mandatory)][string]$Root)
$ErrorActionPreference = 'Stop'

$tag = 'v2.98.0-rc2.windows.1'
$name = 'PortableGit-2.98.0-rc2-64-bit.7z.exe'
$hash = 'c13f2614df47bf2e2630b5a4a16add35af77af422de9b4be1cffc382c43bfb5a'
$root = (New-Item -ItemType Directory -Path $Root -Force).FullName
$archive = Join-Path $root $name
Invoke-WebRequest -UseBasicParsing -Uri "https://github.com/git-for-windows/git/releases/download/$tag/$name" -OutFile $archive
if ((Get-FileHash -LiteralPath $archive).Hash -ine $hash) { throw 'PortableGit archive SHA-256 mismatch' }
$sevenZip = (Get-Command 7z.exe -ErrorAction SilentlyContinue).Source
if (!$sevenZip) { $sevenZip = Join-Path $env:ProgramFiles '7-Zip/7z.exe' }
$git = Join-Path $root 'git'
& $sevenZip x -y "-o$git" $archive | Out-Null
if ($LASTEXITCODE) { throw "PortableGit unpack failed: $LASTEXITCODE" }
return $git
