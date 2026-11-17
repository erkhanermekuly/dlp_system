# Software bill of materials of the agent (TZ 2.1, LC-02): CycloneDX 1.6 JSON, written to docs\sbom\agent.cdx.json.
# Lists the Rust crates that are compiled into dlp-agent.exe for Windows (build-time crates included, test-only
# crates left out) and checks every licence against the permissive ones the specification allows (LC-01).
#   agent\sbom.ps1 [-Out <file>]      exit code 1 when a licence is not on the list
param([string]$Out = (Join-Path (Split-Path -Parent $PSScriptRoot) 'docs\sbom\agent.cdx.json'))
$ErrorActionPreference = 'Stop'
$rustHome = if ($env:DLP_RUST_HOME) { $env:DLP_RUST_HOME } else { Join-Path $env:LOCALAPPDATA 'UniversityDlp\rust' }
$env:RUSTUP_HOME = Join-Path $rustHome 'rustup'; $env:CARGO_HOME = Join-Path $rustHome 'cargo'
$json = & (Join-Path $rustHome 'cargo\bin\cargo.exe') metadata --format-version 1 --filter-platform x86_64-pc-windows-msvc --manifest-path (Join-Path $PSScriptRoot 'Cargo.toml')
if ($LASTEXITCODE -ne 0) { throw 'cargo metadata failed' }
$metadata = $json | ConvertFrom-Json

$packages = @{}
foreach ($package in $metadata.packages) { $packages[$package.id] = $package }
$nodes = @{}
foreach ($node in $metadata.resolve.nodes) { $nodes[$node.id] = $node }

# Everything reachable from the program through normal and build dependencies.
$agent = $metadata.packages | Where-Object { $_.name -eq 'dlp-agent' }
if (-not $agent) { throw 'dlp-agent is not in the workspace' }
$seen = @{}
$queue = New-Object System.Collections.Queue
$queue.Enqueue($agent.id)
while ($queue.Count -gt 0) {
    $id = $queue.Dequeue()
    if ($seen.ContainsKey($id)) { continue }
    $seen[$id] = $true
    foreach ($dependency in $nodes[$id].deps) {
        $kinds = @($dependency.dep_kinds | ForEach-Object { $_.kind })
        if ($kinds.Count -eq 0 -or ($kinds | Where-Object { $_ -ne 'dev' }).Count -gt 0 -or ($kinds -contains $null)) { $queue.Enqueue($dependency.pkg) }
    }
}

# Licences the specification allows: MIT, BSD, Apache 2.0 'and the like' (LC-01).
$allowed = @('MIT', 'Apache-2.0', 'Apache-2.0 WITH LLVM-exception', 'BSD-2-Clause', 'BSD-3-Clause', 'ISC', 'Unicode-3.0', 'Unicode-DFS-2016',
    'Zlib', '0BSD', 'CC0-1.0', 'Unlicense', 'BSL-1.0', 'CDLA-Permissive-2.0', 'OpenSSL')
function Test-Licence([string]$expression) {
    if (-not $expression) { return $false }
    # 'A OR B': one permissive alternative is enough. 'A AND B': every part must be permissive.
    foreach ($alternative in ($expression -replace '[()]', '' -split '\s+OR\s+|/')) {
        $parts = $alternative -split '\s+AND\s+' | ForEach-Object { $_.Trim() }
        if (($parts | Where-Object { $allowed -notcontains $_ }).Count -eq 0) { return $true }
    }
    return $false
}

$components = @()
$refused = @()
foreach ($id in ($seen.Keys | Sort-Object { $packages[$_].name }, { $packages[$_].version })) {
    $package = $packages[$id]
    if (-not $package.source) { continue }   # the crates of the agent itself
    if (-not (Test-Licence $package.license)) { $refused += ('{0} {1}: {2}' -f $package.name, $package.version, $package.license) }
    $component = [ordered]@{
        type = 'library'; name = $package.name; version = $package.version
        purl = ('pkg:cargo/{0}@{1}' -f $package.name, $package.version)
        licenses = @(@{ expression = [string]$package.license })
    }
    if ($package.repository) { $component.externalReferences = @(@{ type = 'vcs'; url = $package.repository }) }
    $components += $component
}
$document = [ordered]@{
    bomFormat = 'CycloneDX'; specVersion = '1.6'; serialNumber = 'urn:uuid:' + [guid]::NewGuid().ToString(); version = 1
    metadata = [ordered]@{
        timestamp = (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')
        component = [ordered]@{ type = 'application'; name = 'dlp-agent'; version = $agent.version; description = 'University DLP agent for Windows (Rust)' }
    }
    components = $components
}
New-Item -ItemType Directory -Force (Split-Path -Parent $Out) | Out-Null
[IO.File]::WriteAllText($Out, ($document | ConvertTo-Json -Depth 8) + "`n")
'{0}: {1} components, spec 1.6' -f (Split-Path -Leaf $Out), $components.Count
if ($refused.Count -gt 0) {
    'Licences outside the allowed list (LC-01):'
    $refused | ForEach-Object { '  ' + $_ }
    exit 1
}
'Every licence is on the allowed list.'
