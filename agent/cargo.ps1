# Runs cargo with the Rust toolchain of this project: agent\cargo.ps1 build --release, agent\cargo.ps1 test ...
# The toolchain, the registry of crates and the build folder live outside OneDrive (its cloud files break builds and
# a build folder holds tens of thousands of files): %LOCALAPPDATA%\UniversityDlp\rust, or DLP_RUST_HOME.
# First use on a computer: download rustup-init.exe from https://rustup.rs and run it with
#   RUSTUP_HOME=<home>\rustup  CARGO_HOME=<home>\cargo  rustup-init.exe -y --no-modify-path --profile minimal
#   --default-toolchain stable-x86_64-pc-windows-msvc -c clippy -c rustfmt
# The linker is the one of Visual Studio Build Tools (MSVC), found by rustc itself.
$ErrorActionPreference = 'Stop'
$rustHome = if ($env:DLP_RUST_HOME) { $env:DLP_RUST_HOME } else { Join-Path $env:LOCALAPPDATA 'UniversityDlp\rust' }
$cargo = Join-Path $rustHome 'cargo\bin\cargo.exe'
if (-not (Test-Path $cargo)) { throw "Rust is not installed in $rustHome (see the head of this script)" }
$env:RUSTUP_HOME = Join-Path $rustHome 'rustup'
$env:CARGO_HOME = Join-Path $rustHome 'cargo'
if (-not $env:CARGO_TARGET_DIR) { $env:CARGO_TARGET_DIR = Join-Path $rustHome 'target' }
$env:PATH = (Join-Path $rustHome 'cargo\bin') + ';' + $env:PATH
Push-Location $PSScriptRoot
try {
    # cargo reports progress and warnings on its error stream: that is not a failure of this script.
    $ErrorActionPreference = 'Continue'
    & $cargo @args
    exit $LASTEXITCODE
}
finally {
    Pop-Location
}
