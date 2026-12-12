#requires -Version 5.1
param([string]$BuildDirectory = 'build/ci')
$ErrorActionPreference = 'Stop'

function Invoke-CMake {
    & cmake @args
    if ($LASTEXITCODE) { throw "CMake failed with exit code $LASTEXITCODE" }
}

$source = (git rev-parse HEAD).Trim()
if ($LASTEXITCODE -or $source -cnotmatch '^[0-9a-f]{40}$') { throw 'Could not identify the checkout' }
$root = [IO.Path]::GetFullPath($BuildDirectory)
$agents = Join-Path $root 'agents'
$candidate = Join-Path $root 'candidate'
New-Item -ItemType Directory -Path $agents,$candidate -Force | Out-Null

$platforms = [ordered]@{ x64='x64'; arm64='ARM64'; arm64ec='ARM64EC' }
foreach ($abi in $platforms.Keys) {
    $dir = Join-Path $root $abi
    Invoke-CMake -S . -B $dir -A $platforms[$abi] -T host=x64
    Invoke-CMake --build $dir --config Release --parallel --target msys-sandbox-compat-agent
    Copy-Item -LiteralPath "$dir/bin/msys-sandbox-compat-agent.dll" -Destination "$agents/agent-$abi.dll"
}

$x64 = Join-Path $root 'x64'
Invoke-CMake --build $x64 --config Release --parallel --target verify-agent-image
$verifier = Join-Path $x64 'bin/verify-agent-image.exe'
$version = ''
foreach ($abi in 'x64','arm64') {
    $dir = Join-Path $root $abi
    $stage = Join-Path $root "$abi-install"
    $configure = @("-DMSYS_SANDBOX_COMPAT_AGENT_SET=$agents",'-DBUILD_TESTING=ON','-DMSYS_SANDBOX_COMPAT_BUILD_TOOLS=ON')
    if ($abi -eq 'arm64') { $configure += "-DMSYS_SANDBOX_COMPAT_HOST_VERIFIER=$verifier" }
    Invoke-CMake -S . -B $dir @configure
    $targets = @('msys-sandbox-compat-shim','psec-run','native-bridge')
    if ($abi -eq 'x64') { $targets += @('appcontainer-run','native-probe','restricted-run') }
    Invoke-CMake --build $dir --config Release --parallel --target @targets
    Invoke-CMake --install $dir --config Release --prefix $stage --component Runtime
    if ($abi -eq 'x64') {
        $version = (& "$stage/bin/msys-sandbox-compat-shim.exe" --version).Trim()
        if ($LASTEXITCODE -or $version -cnotmatch '^\d+\.\d+\.\d+$') { throw 'Invalid product version' }
    }

    $zip = Join-Path $candidate "$abi-runtime.zip"
    Compress-Archive -Path (Join-Path $stage '*') -DestinationPath $zip -Force
    $fixtures = Join-Path $candidate "fixtures/$abi/tests/bin"
    New-Item -ItemType Directory -Path $fixtures -Force | Out-Null
    foreach ($target in $targets | Where-Object { $_ -notin 'msys-sandbox-compat-shim','psec-run' }) {
        Copy-Item -LiteralPath "$dir/tests/bin/$target.exe" -Destination $fixtures
    }
}
$source | Set-Content -LiteralPath "$candidate/source.txt" -Encoding ascii
$version | Set-Content -LiteralPath "$candidate/version.txt" -Encoding ascii

Get-ChildItem -LiteralPath $candidate -Filter '*.zip' -File | Sort-Object Name | ForEach-Object {
    '{0}  {1}' -f (Get-FileHash -LiteralPath $_.FullName).Hash.ToLowerInvariant(), $_.Name
} | Set-Content -LiteralPath "$candidate/SHA256SUMS.txt" -Encoding ascii
Get-ChildItem -LiteralPath $agents -File | Sort-Object Name | ForEach-Object {
    '{0}  {1}' -f (Get-FileHash -LiteralPath $_.FullName).Hash.ToLowerInvariant(), $_.Name
} | Set-Content -LiteralPath "$candidate/agent-sha256.txt" -Encoding ascii
