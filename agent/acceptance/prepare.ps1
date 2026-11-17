# Prepares the acceptance check of the agent (no administrator rights needed): builds the package of the agent, its
# installer and a server program for the check. Then, from PowerShell started as Administrator:
#   powershell -ExecutionPolicy Bypass -File agent\acceptance\run-elevated.ps1
param([switch]$SkipAgentBuild)
$ErrorActionPreference = 'Stop'
$agent = Split-Path -Parent $PSScriptRoot
$root = Split-Path -Parent $agent
$out = Join-Path $root 'output\acceptance'
New-Item -ItemType Directory -Force $out | Out-Null

if ($SkipAgentBuild) { & (Join-Path $agent 'package.ps1') -SkipBuild } else { & (Join-Path $agent 'package.ps1') }
& (Join-Path $agent 'installer\build-msi.ps1')

Push-Location (Join-Path $root 'server')
try {
    & .\go.ps1 build -trimpath -o (Join-Path $out 'dlp-server.exe') ./cmd/dlp-server
    if ($LASTEXITCODE -ne 0) { throw 'The server for the check was not built' }
}
finally { Pop-Location }
'Ready. Now, from PowerShell started as Administrator:'
'  powershell -ExecutionPolicy Bypass -File "' + (Join-Path $PSScriptRoot 'run-elevated.ps1') + '"'
