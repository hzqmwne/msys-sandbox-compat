param([ValidateSet('x64','arm64')][string]$MsvcTarget = 'x64')

$ErrorActionPreference = 'Stop'
$vswhere = [Environment]::ExpandEnvironmentVariables('%ProgramFiles(x86)%\Microsoft Visual Studio\Installer\vswhere.exe')
$component = if ($MsvcTarget -eq 'arm64') { 'Microsoft.VisualStudio.Component.VC.Tools.ARM64' }
    else { 'Microsoft.VisualStudio.Component.VC.Tools.x86.x64' }
$installation = & $vswhere -latest -products '*' -requires $component -property installationPath
if (!$installation) { throw "Visual Studio C++ $MsvcTarget tools are required." }
$vcVersion = (Get-Content (Join-Path $installation 'VC\Auxiliary\Build\Microsoft.VCToolsVersion.default.txt')).Trim()
$vc = Join-Path $installation "VC\Tools\MSVC\$vcVersion"
$sdk = [Environment]::ExpandEnvironmentVariables('%ProgramFiles(x86)%\Windows Kits\10')
$sdkVersion = Get-ChildItem (Join-Path $sdk 'Include') -Directory | Where-Object { Test-Path (Join-Path $_.FullName 'um\windows.h') } | Sort-Object Name -Descending | Select-Object -First 1 -ExpandProperty Name
$toolHost = if ($env:PROCESSOR_ARCHITECTURE -eq 'ARM64' -and
    (Test-Path -LiteralPath "$vc\bin\Hostarm64\$MsvcTarget\cl.exe")) { 'arm64' } else { 'x64' }
$sdkBin = "$sdk\bin\$sdkVersion\$toolHost"
if (!(Test-Path -LiteralPath "$sdkBin\rc.exe")) { $sdkBin = "$sdk\bin\$sdkVersion\x64" }
$env:INCLUDE = "$vc\include;$sdk\Include\$sdkVersion\ucrt;$sdk\Include\$sdkVersion\shared;$sdk\Include\$sdkVersion\um"
$env:LIB = "$vc\lib\$MsvcTarget;$sdk\Lib\$sdkVersion\ucrt\$MsvcTarget;$sdk\Lib\$sdkVersion\um\$MsvcTarget"
$env:PATH = "$vc\bin\Host$toolHost\$MsvcTarget;$sdkBin;$env:PATH"
$cmake = Join-Path $installation 'Common7\IDE\CommonExtensions\Microsoft\CMake\CMake\bin\cmake.exe'
