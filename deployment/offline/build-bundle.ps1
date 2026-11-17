<#
.SYNOPSIS
Builds the offline installation bundle of University DLP on Windows with WSL (TZ 2.1, DP-02, LC-04).

.DESCRIPTION
1. Cross-builds the Linux programs with server\go.ps1 (output\offline\build\bin).
2. Fetches the operating system packages inside WSL distributions that have internet: an Ubuntu 24.04 one and/or
   an AlmaLinux 9 one (deployment/offline/fetch-packages.sh; the AlmaLinux one needs createrepo_c and
   dnf-plugins-core). The packages land in output\offline\packages.
3. Assembles the bundle with deployment/offline/build-bundle.sh inside WSL:
   output\offline\university-dlp-<version>-offline.tar.gz and its .sha256.

The console is taken from frontend\dist; build it first (npm.cmd ci; npm.cmd run build in frontend). Tesseract is
taken from output\ocr\linux-x64, made by deployment/ocr/build-tesseract.sh (deployment\ocr\README.md).

.EXAMPLE
deployment\offline\build-bundle.ps1 -UbuntuDistro Ubuntu-24.04 -AlmaDistro AlmaLinux-9
.EXAMPLE
deployment\offline\build-bundle.ps1 -UbuntuDistro dlp-ubuntu -SkipFetch    # packages fetched earlier
#>
param(
    [string]$UbuntuDistro = '',
    [string]$AlmaDistro = '',
    [switch]$SkipFetch
)
$ErrorActionPreference = 'Stop'
$root = (Resolve-Path (Join-Path $PSScriptRoot '..\..')).Path
$output = Join-Path $root 'output\offline'
$bin = Join-Path $output 'build\bin'

function ConvertTo-WslPath([string]$path) {
    '/mnt/' + $path.Substring(0, 1).ToLower() + $path.Substring(2).Replace('\', '/')
}
function Invoke-Wsl([string]$distro, [string[]]$arguments) {
    & wsl.exe -d $distro -u root -- @arguments
    if ($LASTEXITCODE -ne 0) { throw "wsl -d $distro $($arguments -join ' ') failed ($LASTEXITCODE)" }
}

if (-not $UbuntuDistro -and -not $AlmaDistro) { throw 'Give -UbuntuDistro and/or -AlmaDistro (WSL distributions).' }
if (-not (Test-Path (Join-Path $root 'frontend\dist\index.html'))) { throw 'No frontend\dist: npm.cmd run build in frontend first.' }
if (-not (Test-Path (Join-Path $root 'output\ocr\linux-x64\tesseract'))) {
    throw 'No output\ocr\linux-x64: build Tesseract first (deployment\ocr\README.md, build-tesseract.sh in WSL).'
}

Write-Output '== Linux programs'
New-Item -ItemType Directory -Force $bin | Out-Null
$saved = @{ GOOS = $env:GOOS; GOARCH = $env:GOARCH; CGO_ENABLED = $env:CGO_ENABLED }
try {
    $env:GOOS = 'linux'; $env:GOARCH = 'amd64'; $env:CGO_ENABLED = '0'
    Push-Location (Join-Path $root 'server')
    foreach ($tool in 'dlp-server', 'dlp-backup-report', 'dlp-collector', 'dlp-session-recorder') {
        & .\go.ps1 build -trimpath '-ldflags=-s -w' -o (Join-Path $bin $tool) "./cmd/$tool"
        if ($LASTEXITCODE -ne 0) { throw "go build $tool failed" }
    }
} finally {
    Pop-Location
    foreach ($name in $saved.Keys) {
        if ($null -eq $saved[$name]) { Remove-Item "env:$name" -ErrorAction SilentlyContinue }
        else { Set-Item "env:$name" $saved[$name] }
    }
}

$repo = ConvertTo-WslPath $root
$packages = Join-Path $output 'packages'
New-Item -ItemType Directory -Force $packages | Out-Null
if (-not $SkipFetch) {
    foreach ($pair in @(@($UbuntuDistro, 'ubuntu-24.04'), @($AlmaDistro, 'el9'))) {
        $distro, $os = $pair
        if (-not $distro) { continue }
        Write-Output "== Packages for $os in WSL $distro"
        Invoke-Wsl $distro @('bash', "$repo/deployment/offline/fetch-packages.sh", '/var/tmp/dlp-offline-packages')
        Invoke-Wsl $distro @('bash', '-c', "rm -rf '$(ConvertTo-WslPath $packages)/$os' && cp -r /var/tmp/dlp-offline-packages/$os '$(ConvertTo-WslPath $packages)/'")
    }
}

Write-Output '== Bundle'
$assembler = if ($UbuntuDistro) { $UbuntuDistro } else { $AlmaDistro }
Invoke-Wsl $assembler @('bash', "$repo/deployment/offline/build-bundle.sh", '--packages', (ConvertTo-WslPath $packages),
    '--binaries', (ConvertTo-WslPath $bin), '--out', (ConvertTo-WslPath $output))
