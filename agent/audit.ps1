# Checks the agent's Rust dependencies (agent\Cargo.lock) against the RustSec advisory database (TZ SC-04).
#
#   agent\audit.ps1
#
# Needs cargo-audit: either the released binary unpacked into data\tools\cargo-audit (the script finds
# cargo-audit.exe anywhere under that folder), or `cargo install cargo-audit --locked` (then it is in CARGO_HOME\bin).
# The advisory database is fetched from GitHub into %LOCALAPPDATA%\UniversityDlp\rust\advisory-db (outside OneDrive),
# so the check needs the Internet. Exit code 0: no known vulnerabilities; 1: there are, they are listed.
param(
    [switch]$NoFetch
)
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$lock = Join-Path $PSScriptRoot 'Cargo.lock'
if (!(Test-Path $lock)) { throw "No $lock" }

$home_ = Join-Path $env:LOCALAPPDATA 'UniversityDlp\rust'
$tool = Get-ChildItem (Join-Path $root 'data\tools\cargo-audit') -Recurse -Filter 'cargo-audit.exe' -ErrorAction SilentlyContinue |
    Select-Object -First 1 -ExpandProperty FullName
if (!$tool) {
    $installed = Join-Path $home_ 'cargo\bin\cargo-audit.exe'
    if (Test-Path $installed) { $tool = $installed }
}
if (!$tool) {
    throw 'cargo-audit is not here: unpack its release into data\tools\cargo-audit or run agent\cargo.cmd install cargo-audit --locked'
}

$arguments = @('audit', '--file', $lock, '--db', (Join-Path $home_ 'advisory-db'), '--color', 'never')
if ($NoFetch) { $arguments += '--no-fetch' }
# cargo-audit writes its progress to stderr: that is not a failure.
$ErrorActionPreference = 'Continue'
& $tool @arguments
$code = $LASTEXITCODE
if ($code -eq 0) { Write-Host 'No known vulnerabilities in the dependencies of the agent.' }
else { Write-Host "cargo-audit finished with code ${code}: see the list above." }
exit $code
