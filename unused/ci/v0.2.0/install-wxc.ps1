#requires -Version 5.1
param([Parameter(Mandatory)][string]$Root)
$ErrorActionPreference = 'Stop'
$Root = [IO.Path]::GetFullPath($Root)
New-Item -ItemType Directory -Force $Root | Out-Null
$archive = Join-Path $Root 'mxc-sdk.tgz'
$url = 'https://registry.npmjs.org/@microsoft/mxc-sdk/-/mxc-sdk-1.1.0.tgz'
$sha = '22806bcc1ff61768c47c8463905129cd479a96bcfcd54c9acf93f316e4b82e19'
Invoke-WebRequest -UseBasicParsing -Uri $url -OutFile $archive
if ((Get-FileHash -LiteralPath $archive -Algorithm SHA256).Hash -ne $sha) {
    throw 'MXC SDK SHA256 mismatch'
}
& tar.exe -xf $archive -C $Root package/bin/arm64
if ($LASTEXITCODE) { throw 'MXC SDK extraction failed' }
$exe = Join-Path $Root 'package/bin/arm64/wxc-exec.exe'
$reader = [IO.BinaryReader]::new([IO.File]::OpenRead($exe))
try {
    $reader.BaseStream.Position = 0x3c
    $reader.BaseStream.Position = $reader.ReadInt32()
    if ($reader.ReadUInt32() -ne 0x4550 -or $reader.ReadUInt16() -ne 0xaa64) {
        throw 'Expected native ARM64 wxc-exec.exe'
    }
} finally {
    $reader.Dispose()
}
