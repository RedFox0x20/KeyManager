# Builds the installer and a portable archive for Windows.
#
#   packaging\windows\build.ps1 [-SkipBuild]
#
# Needs WiX 5 for the installer: dotnet tool install --global wix --version 5.0.2
param([switch]$SkipBuild)

$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $true

$root = (Resolve-Path "$PSScriptRoot\..\..").Path
$target = if ($env:CARGO_TARGET_DIR) { $env:CARGO_TARGET_DIR } else { "$root\target" }
$output = "$target\packages"
$stage = "$target\stage"
$manifest = Get-Content "$root\Cargo.toml" -Raw
$version = [regex]::Match($manifest, '(?m)^version = "(.+?)"').Groups[1].Value

if (-not $SkipBuild) {
    cargo build --manifest-path "$root\Cargo.toml" --package keymanager --package keymanager-window --release --locked
}

Remove-Item $stage -Recurse -Force -ErrorAction Ignore
New-Item $stage, $output -ItemType Directory -Force | Out-Null
Copy-Item "$target\release\keymanager.exe", "$target\release\keymanager-window.exe", "$target\release\km-*.exe" $stage
Copy-Item "$PSScriptRoot\start-agent.vbs" $stage
Copy-Item "$root\LICENSE" "$stage\LICENSE.txt"
Copy-Item "$root\packaging\THIRD-PARTY-LICENSES.txt" $stage
# The font is inside the program.
Copy-Item "$root\apps\keymanager\assets\fonts\Inter-LICENSE.txt" $stage
& "$stage\keymanager.exe" completions powershell |
    Set-Content "$stage\keymanager-completions.ps1" -Encoding utf8

$zip = "$output\keymanager-$version-windows-x86_64-portable.zip"
Compress-Archive "$stage\*" $zip -Force

wix build "$PSScriptRoot\keymanager.wxs" -arch x64 `
    -define "Version=$version" -define "Stage=$stage" -define "Icons=$root\packaging\icons" `
    -out "$output\keymanager-$version-windows-x86_64.msi"

Get-ChildItem $output
