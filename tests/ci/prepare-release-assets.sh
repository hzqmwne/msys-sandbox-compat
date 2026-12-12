#!/usr/bin/env bash
set -euo pipefail

candidate=$(cd "$1" && pwd)
release=$2
version=$(tr -d '\r\n' < "$candidate/version.txt")
source=$(tr -d '\r\n' < "$candidate/source.txt")

[[ "$version" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]]
[[ "$source" == "$GITHUB_SHA" ]]
[[ "$GITHUB_REF_TYPE" != tag || "$GITHUB_REF_NAME" == "v$version" ]]
(cd "$candidate" && sha256sum --strict --check SHA256SUMS.txt)

mkdir -p "$release"
for abi in x64 arm64; do
    archive="$release/msys-sandbox-compat-v$version-$abi.zip"
    cp "$candidate/$abi-runtime.zip" "$archive"
    unzip -p "$archive" bin/msys-sandbox-compat-shim.exe > "$release/msys-sandbox-compat-shim-$abi.exe"
    unzip -p "$archive" bin/psec-run.exe > "$release/psec-run-$abi.exe"
done
(cd "$release" && sha256sum -- *.zip *.exe > SHA256SUMS.txt)
