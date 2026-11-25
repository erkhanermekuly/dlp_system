# Builds the package of the agent into agent\dist (or -Dist): what the installer and the update carry.
#
#   dlp-agent.exe        the agent (Rust): the service, its watchdog, the helpers it starts of itself
#   dlp-inspect.exe      the content module: the same reader of documents, archives and pictures as on the server (Go)
#   ocr\                 Tesseract with Kazakh, Russian and English, when it was built (deployment\ocr)
#   apply-update.ps1     puts a verified update in place
#   LICENSES\            licences of everything inside
#
# Beside it, in the build folder, lies dlp_setup.dll: the checks of the window of the installer (crate dlp-setup), which
# agent\installer\build-msi.ps1 puts inside the package; it is not installed on the computer.
#
# agent\package.ps1 [-SkipBuild] [-Dist <folder>]
param([switch]$SkipBuild, [string]$Dist = (Join-Path $PSScriptRoot 'dist'))
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$rustHome = if ($env:DLP_RUST_HOME) { $env:DLP_RUST_HOME } else { Join-Path $env:LOCALAPPDATA 'UniversityDlp\rust' }
$target = if ($env:CARGO_TARGET_DIR) { $env:CARGO_TARGET_DIR } else { Join-Path $rustHome 'target' }

if (-not $SkipBuild) {
    & (Join-Path $PSScriptRoot 'cargo.ps1') build --release -p dlp-agent -p dlp-setup
    if ($LASTEXITCODE -ne 0) { throw 'The agent was not built' }
}
$agent = Join-Path $target 'release\dlp-agent.exe'
if (-not (Test-Path $agent)) { throw "No built agent at $agent" }

New-Item -ItemType Directory -Force $Dist | Out-Null
Get-ChildItem $Dist -Force | Remove-Item -Recurse -Force
Copy-Item $agent (Join-Path $Dist 'dlp-agent.exe')

# The content module is built from the code of the server.
Push-Location (Join-Path $root 'server')
try {
    & .\go.ps1 build -trimpath -ldflags '-s -w' -o (Join-Path $Dist 'dlp-inspect.exe') ./cmd/dlp-inspect
    if ($LASTEXITCODE -ne 0) { throw 'The content module was not built' }
}
finally { Pop-Location }

$ocr = Join-Path $root 'output\ocr\windows-x64'
if (Test-Path (Join-Path $ocr 'tesseract.exe')) {
    Copy-Item $ocr (Join-Path $Dist 'ocr') -Recurse
}
else {
    Write-Warning 'No Tesseract build in output\ocr\windows-x64: text on pictures will be read by the OCR of Windows only (no Kazakh)'
}
Copy-Item (Join-Path $PSScriptRoot 'installer\apply-update.ps1') $Dist

# Licences: the crates inside the agent, as cargo names them; the modules of the content module are in the SBOM of
# the server (docs\sbom\server.cdx.json); Tesseract brings its own in ocr\LICENSES.
$licences = Join-Path $Dist 'LICENSES'
New-Item -ItemType Directory -Force $licences | Out-Null
$env:RUSTUP_HOME = Join-Path $rustHome 'rustup'; $env:CARGO_HOME = Join-Path $rustHome 'cargo'
$metadata = & (Join-Path $rustHome 'cargo\bin\cargo.exe') metadata --format-version 1 --filter-platform x86_64-pc-windows-msvc --manifest-path (Join-Path $PSScriptRoot 'Cargo.toml') | ConvertFrom-Json
$lines = @('University DLP agent: third-party components', '', 'Rust crates (name, version, licence, source):')
$metadata.packages | Where-Object { $_.source } | Sort-Object name, version | ForEach-Object {
    $lines += ('  {0} {1}  {2}  {3}' -f $_.name, $_.version, $_.license, $_.repository)
}
$lines += @('', 'Content module dlp-inspect.exe: Go modules of the server, see docs/sbom/server.cdx.json.', 'Tesseract OCR and its language data: see ocr/LICENSES.')
[IO.File]::WriteAllLines((Join-Path $licences 'THIRD-PARTY.txt'), $lines)

Get-ChildItem $Dist -Recurse -File | ForEach-Object {
    '{0,-46} {1,12:N0}  {2}' -f $_.FullName.Substring($Dist.Length + 1), $_.Length, (Get-FileHash $_.FullName -Algorithm SHA256).Hash.Substring(0, 16).ToLower()
}
