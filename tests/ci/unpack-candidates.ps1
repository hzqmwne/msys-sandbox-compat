#requires -Version 5.1
param([Parameter(Mandatory)][string]$Root)
$ErrorActionPreference = 'Stop'

$candidates = Join-Path $Root 'candidates'
$checksums = @(Get-Content -LiteralPath (Join-Path $candidates 'SHA256SUMS.txt'))
if ($checksums.Count -ne 2) { throw 'Expected two candidate archive checksums' }
foreach ($abi in 'x64','arm64') {
    $name = "$abi-runtime.zip"
    $zip = Join-Path $candidates $name
    $hash = (Get-FileHash -LiteralPath $zip).Hash.ToLowerInvariant()
    if ($checksums -cnotcontains "$hash  $name") { throw "Invalid checksum for $name" }
    Expand-Archive -LiteralPath $zip -DestinationPath (Join-Path $Root "packages/$abi")
}
