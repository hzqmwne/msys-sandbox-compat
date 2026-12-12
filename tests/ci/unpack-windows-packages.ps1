#requires -Version 5.1
param(
    [Parameter(Mandatory)][string]$CandidateDirectory,
    [Parameter(Mandatory)][string]$PackageRoot,
    [ValidateSet('all','x64','arm64')][string]$Architecture = 'all',
    [string]$ExpectedSource = $env:GITHUB_SHA
)
$ErrorActionPreference = 'Stop'
$candidate = (Resolve-Path -LiteralPath $CandidateDirectory).Path
$source = (Get-Content -LiteralPath "$candidate/source.txt" -Raw).Trim()
$version = (Get-Content -LiteralPath "$candidate/version.txt" -Raw).Trim()
if ($source -cnotmatch '^[0-9a-f]{40}$' -or ($ExpectedSource -and $ExpectedSource -cne $source)) {
    throw "Unexpected candidate commit $source"
}
if ($version -cnotmatch '^\d+\.\d+\.\d+$') { throw 'Invalid candidate version' }
$checksums = @(Get-Content -LiteralPath "$candidate/SHA256SUMS.txt")
if ($checksums.Count -ne 2) { throw 'Expected two package checksums' }
foreach ($abi in 'x64','arm64') {
    $name = "$abi-runtime.zip"
    $zip = Join-Path $candidate $name
    $hash = (Get-FileHash -LiteralPath $zip).Hash.ToLowerInvariant()
    if ($checksums -cnotcontains "$hash  $name") { throw "Invalid checksum for $name" }
    if ($Architecture -in 'all',$abi) {
        Expand-Archive -LiteralPath $zip -DestinationPath (Join-Path $PackageRoot $abi)
    }
}
Write-Output "Verified packages for commit $source, version $version"
