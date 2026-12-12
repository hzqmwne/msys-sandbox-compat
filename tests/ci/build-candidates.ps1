#requires -Version 5.1
param(
    [string]$BuildDirectory = 'build/ci',
    [ValidateSet('normal','create')][string]$LoaderProbe = 'normal'
)
$ErrorActionPreference = 'Stop'

function Invoke-CMake {
    & cmake @args
    if ($LASTEXITCODE) { throw "CMake failed with exit code $LASTEXITCODE" }
}

$root = [IO.Path]::GetFullPath($BuildDirectory)
$agents = Join-Path $root 'agent-set'
$packages = Join-Path $root 'candidates'
$fixtures = Join-Path $root 'fixtures'
$loaderOptions = @()
if ($LoaderProbe -eq 'create') {
    $loaderOptions = @('-DMSYS_SANDBOX_COMPAT_TRACE_LEGACY_PERL_MAP=ON',
        '-DMSYS_SANDBOX_COMPAT_LOADER_PROBE=create')
}
New-Item -ItemType Directory -Force $agents,$packages,$fixtures | Out-Null
$platforms = [ordered]@{x64='x64'; arm64='ARM64'; arm64ec='ARM64EC'}
foreach ($abi in $platforms.Keys) {
    $dir = Join-Path $root $abi
    $buildRuntime = $abi -ne 'arm64ec'
    Invoke-CMake -S . -B $dir -A $platforms[$abi] '-T' 'host=x64' `
        "-DBUILD_TESTING=$([int]$buildRuntime)" "-DMSYS_SANDBOX_COMPAT_BUILD_TOOLS=$([int]$buildRuntime)" @loaderOptions
    Invoke-CMake --build $dir --config Release --parallel --target msys-sandbox-compat-agent
    Copy-Item -LiteralPath (Join-Path $dir 'bin/msys-sandbox-compat-agent.dll') `
        -Destination (Join-Path $agents "msys-sandbox-compat-agent-$abi.dll")
}
$x64 = Join-Path $root 'x64'
Invoke-CMake --build $x64 --config Release --parallel --target verify-agent-image
$verifier = Join-Path $x64 'bin/verify-agent-image.exe'
$manifests = @()
foreach ($abi in 'x64','arm64') {
    $dir = Join-Path $root $abi
    $settings = @("-DMSYS_SANDBOX_COMPAT_AGENT_SET=$agents")
    if ($abi -eq 'arm64') { $settings += "-DMSYS_SANDBOX_COMPAT_HOST_VERIFIER=$verifier" }
    Invoke-CMake -S . -B $dir @settings @loaderOptions
    $targets = @('msys-sandbox-compat-shim','psec-run','native-bridge','native-probe','appcontainer-run','restricted-run')
    if ($abi -eq 'x64') {
        $targets += @('identify-test','object-security-test','inline-hook-test','import-name-client',
            'stream-write-test','conpty-input-test')
    }
    Invoke-CMake --build $dir --config Release --parallel --target @targets
    $manifests += (Get-FileHash -LiteralPath (Join-Path $dir 'agent-manifest.tsv')).Hash
    $stage = Join-Path $root "$abi-install"
    Invoke-CMake --install $dir --config Release --prefix $stage --component Runtime
    Compress-Archive -Path (Join-Path $stage '*') -DestinationPath (Join-Path $packages "$abi-runtime.zip")
    $fixtureBin = Join-Path $fixtures "$abi/tests/bin"
    New-Item -ItemType Directory -Force $fixtureBin | Out-Null
    foreach ($name in 'native-bridge','native-probe','appcontainer-run','restricted-run') {
        Copy-Item -LiteralPath (Join-Path $dir "tests/bin/$name.exe") -Destination $fixtureBin
    }
}
if ($manifests[0] -cne $manifests[1]) { throw 'The two shims embed different agent manifests' }

& ctest --test-dir $x64 -C Release --output-on-failure --no-tests=error `
    -R '^(identify|object-security|inline-hook|stream-write|conpty-input)$'
if ($LASTEXITCODE) { throw 'x64 CTest failed' }

$version = (& (Join-Path $root 'x64-install/bin/msys-sandbox-compat-shim.exe') --version)
if ($LASTEXITCODE -or $version -cnotmatch '^\d+\.\d+\.\d+$') { throw 'Invalid candidate version' }
[IO.File]::WriteAllText((Join-Path $packages 'version.txt'), $version)
$checksums = foreach ($abi in 'x64','arm64') {
    $name = "$abi-runtime.zip"
    $hash = (Get-FileHash -LiteralPath (Join-Path $packages $name)).Hash.ToLowerInvariant()
    "$hash  $name"
}
$checksums | Set-Content -LiteralPath (Join-Path $packages 'SHA256SUMS.txt') -Encoding ascii
$checksums
if ($env:GITHUB_OUTPUT) { "version=$version" >> $env:GITHUB_OUTPUT }
