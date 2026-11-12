# Runs the Go toolchain that lives in data\go (portable, not installed system-wide), with its caches inside data\.
#   .\go.ps1 build ./...        .\go.ps1 test ./...        .\go.ps1 vet ./...
$root = Split-Path -Parent $PSScriptRoot
$env:GOROOT = Join-Path $root 'data\go'
$env:GOPATH = Join-Path $root 'data\gopath'
$env:GOCACHE = Join-Path $root 'data\gocache'
$env:GOFLAGS = '-mod=mod'
$env:GOTOOLCHAIN = 'local'
$env:CGO_ENABLED = '0'
& (Join-Path $PSScriptRoot 'materialize.ps1')  # OneDrive cloud files break Go 1.27 (see the script)
Push-Location $PSScriptRoot
try { & (Join-Path $env:GOROOT 'bin\go.exe') @args; exit $LASTEXITCODE } finally { Pop-Location }
