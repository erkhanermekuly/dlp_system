<#
.SYNOPSIS
Static analysis and dependency checks of University DLP in one run (TZ 2.1, SC-04: NIST SSDF PW.7, PW.8, RV.1).
.DESCRIPTION
Server (Go): go vet for the Windows and the Linux build, gofmt on the files changed since the given revision,
govulncheck when it is installed (data\gopath\bin). Agent (Rust): cargo clippy over the whole workspace with every
warning an error. Console: the TypeScript compiler in strict mode, the three languages and the server's export labels.
Browser extension and Windows deployment: script syntax. With -Online also the checks that need the internet: npm audit of the
console and cargo audit of the agent (RustSec database). Writes a summary and exits with 1 when a check fails.
The review of every change by a second developer (SC-04) is a step of the merge, not of this script.
.EXAMPLE
deployment\code-checks.ps1                  # offline checks
deployment\code-checks.ps1 -Online -Since release-0.5.0~10
#>
param(
    [switch]$Online,
    [string]$Since = 'HEAD~1'
)
$ErrorActionPreference = 'Continue'
$root = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path
$results = New-Object System.Collections.ArrayList

function Step([string]$name, [scriptblock]$body) {
    Write-Host "== $name"
    $output = & $body 2>&1 | Out-String
    $passed = $LASTEXITCODE -eq 0
    if ($output.Trim()) { Write-Host $output.TrimEnd() }
    [void]$results.Add([pscustomobject]@{ Check = $name; Passed = $passed })
    $global:LASTEXITCODE = 0
}

# ---- server (Go) ----
Push-Location (Join-Path $root 'server')
foreach ($os in 'windows', 'linux') {
    Step "go vet ($os)" {
        $saved = $env:GOOS; $env:GOOS = $os
        try { & .\go.ps1 vet ./... } finally { if ($null -eq $saved) { Remove-Item env:GOOS } else { $env:GOOS = $saved } }
    }
}
Step "gofmt (Go files changed since $Since)" {
    $tracked = @(git -C $root diff --name-only --diff-filter=ACMR $Since -- 'server/*.go')
    if ($LASTEXITCODE -ne 0) { return }
    $untracked = @(git -C $root ls-files --others --exclude-standard -- 'server/*.go')
    if ($LASTEXITCODE -ne 0) { return }
    $changed = @(($tracked + $untracked) | Where-Object { $_ -like '*.go' } | Sort-Object -Unique)
    $unformatted = @()
    if ($changed.Count -gt 0) {
        $gofmt = Join-Path $root 'data\go\bin\gofmt.exe'
        if (-not (Test-Path -LiteralPath $gofmt -PathType Leaf)) {
            "Go formatter is missing: $gofmt"
            $global:LASTEXITCODE = 1
            return
        }
        $unformatted = @(& $gofmt -l ($changed | ForEach-Object { Join-Path $root $_ }))
        if ($LASTEXITCODE -ne 0) { return }
    }
    if ($unformatted.Count -gt 0) { $unformatted; $global:LASTEXITCODE = 1 } else { "$($changed.Count) files formatted"; $global:LASTEXITCODE = 0 }
}
$govulncheck = Join-Path $root 'data\gopath\bin\govulncheck.exe'
if (Test-Path $govulncheck) {
    Step 'govulncheck (known vulnerabilities in the code that is called)' {
        $env:GOROOT = Join-Path $root 'data\go'; $env:GOPATH = Join-Path $root 'data\gopath'; $env:GOFLAGS = '-mod=mod'
        $env:PATH = (Join-Path $root 'data\go\bin') + ';' + $env:PATH  # govulncheck asks the go command about the module
        & $govulncheck ./...
    }
} else {
    Write-Host '== govulncheck is not installed: server\go.ps1 install golang.org/x/vuln/cmd/govulncheck@latest'
}
Pop-Location

# ---- agent (Rust) ----
Step 'cargo clippy (agent, every warning is an error)' {
    & cmd /c "`"$root\agent\cargo.cmd`" clippy --workspace --all-targets -- -D warnings 2>&1"
}

# ---- console (TypeScript) ----
Push-Location (Join-Path $root 'frontend')
Step 'tsc --noEmit (strict TypeScript)' { & npx.cmd tsc --noEmit -p . }
Step 'three languages complete' { & node scripts/i18n.mjs check }
Step 'server export labels match the console' { & node scripts/server-words.mjs check }
if ($Online) { Step 'npm audit (console dependencies)' { & npm.cmd audit --omit=dev } }
Pop-Location

# ---- browser extension ----
Step 'browser extension: syntax of every script' {
    $failed = 0
    foreach ($script in Get-ChildItem (Join-Path $root 'browser-extension') -Filter '*.js') {
        & node --check $script.FullName
        if ($LASTEXITCODE -ne 0) { $failed++ }
    }
    $global:LASTEXITCODE = [int]($failed -gt 0)
}

Step 'PowerShell script syntax' {
    $scripts = @(git -C $root ls-files --cached --others --exclude-standard -- '*.ps1' | Sort-Object -Unique)
    if ($LASTEXITCODE -ne 0) { return }
    $problems = foreach ($script in $scripts) {
        $path = Join-Path $root $script
        if (-not (Test-Path -LiteralPath $path -PathType Leaf)) { continue }
        $parseErrors = $null
        [void][System.Management.Automation.Language.Parser]::ParseFile($path, [ref]$null, [ref]$parseErrors)
        $parseErrors
    }
    $problems | ForEach-Object { $_.ToString() }
    $global:LASTEXITCODE = [int][bool]$problems
}

if ($Online) { Step 'cargo audit (agent dependencies, RustSec)' { & powershell -NoProfile -ExecutionPolicy Bypass -File (Join-Path $root 'agent\audit.ps1') } }

Write-Host ''
$results | Format-Table -AutoSize | Out-String | Write-Host
if (@($results | Where-Object { -not $_.Passed }).Count -gt 0) { exit 1 }
exit 0
