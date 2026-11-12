# Software bill of materials (ТЗ 2.1, LC-02): CycloneDX 1.6 JSON for each part of a release, written to docs/sbom.
#   server  — the Go module (dlp-server, dlp-collector, dlp-backup-report, dlp-session-recorder), with licences
#   console — the npm packages that reach the browser (development tools left out)
#   agent   — the NuGet packages of the Windows agent
# Tools: cyclonedx-gomod and dotnet-CycloneDX are installed into data\ (see docs/security.md); the npm one runs with npx.
param([string]$Out = (Join-Path (Split-Path -Parent $PSScriptRoot) 'docs\sbom'))
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
New-Item -ItemType Directory -Force $Out | Out-Null

# Server (Go)
& (Join-Path $root 'server\materialize.ps1')
$env:GOROOT = Join-Path $root 'data\go'; $env:GOPATH = Join-Path $root 'data\gopath'; $env:GOCACHE = Join-Path $root 'data\gocache'
$env:GOFLAGS = '-mod=mod'; $env:GOTOOLCHAIN = 'local'; $env:CGO_ENABLED = '0'
$env:PATH = (Join-Path $env:GOROOT 'bin') + ';' + $env:PATH
& (Join-Path $root 'data\gopath\bin\cyclonedx-gomod.exe') mod -json -licenses -output (Join-Path $Out 'server.cdx.json') (Join-Path $root 'server')
if ($LASTEXITCODE -ne 0) { throw 'SBOM of the server failed' }

# Console (npm, production dependencies only)
Push-Location (Join-Path $root 'frontend')
try {
    npx.cmd --yes @cyclonedx/cyclonedx-npm@7.0.0 --omit dev --output-format JSON --output-file (Join-Path $Out 'console.cdx.json')
    if ($LASTEXITCODE -ne 0) { throw 'SBOM of the console failed' }
} finally { Pop-Location }

# Agent (NuGet)
$env:DOTNET_ROOT = Join-Path $root 'data\dotnet'
$env:PATH = $env:DOTNET_ROOT + ';' + $env:PATH
& (Join-Path $root 'data\tools\dotnet-tools\dotnet-CycloneDX.exe') (Join-Path $root 'agent-windows\UniversityDlp.Agent.csproj') `
    --output $Out --filename 'agent.cdx.json' --output-format Json
if ($LASTEXITCODE -ne 0) { throw 'SBOM of the agent failed' }

Get-ChildItem $Out -Filter '*.cdx.json' | ForEach-Object {
    $doc = Get-Content $_.FullName -Raw | ConvertFrom-Json
    '{0}: {1} components, spec {2}' -f $_.Name, @($doc.components).Count, $doc.specVersion
}
