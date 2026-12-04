param([string]$Destination = './data/backups')
# Backup of the Windows Compose installation. Encryption uses dlp-backup-report and keeps the clear streams off disk.
$ErrorActionPreference = 'Stop'
$sealing = [bool]$env:DLP_BACKUP_KEY_FILE
if (!$sealing -and $env:DLP_BACKUP_ALLOW_PLAIN -ne '1') {
    throw 'Set DLP_BACKUP_KEY_FILE to the backup key (dlp-backup-report keygen --out FILE), or DLP_BACKUP_ALLOW_PLAIN=1 for an unencrypted database-only backup.'
}

$reportTool = Join-Path (Split-Path $PSScriptRoot -Parent) 'data/bin/dlp-backup-report.exe'
if ($env:DLP_REPORT_TOOL) { $reportTool = $env:DLP_REPORT_TOOL }
$workingPath = (Get-Location -PSProvider FileSystem).ProviderPath
$dockerTool = (Get-Command docker -CommandType Application -ErrorAction Stop | Select-Object -First 1).Source
if ($sealing -or $env:DLP_BACKUP_REPORT_SERVER) {
    $reportTool = (Get-Command $reportTool -CommandType Application -ErrorAction Stop | Select-Object -First 1).Source
}

New-Item -ItemType Directory -Force -Path $Destination | Out-Null
$destinationPath = (Resolve-Path -LiteralPath $Destination).ProviderPath
$stamp = Get-Date -Format 'yyyyMMdd-HHmmss'
$dumpName = "dlp-$stamp.dump"
$archive = Join-Path $destinationPath $(if ($sealing) { "$dumpName.sealed" } else { $dumpName })
$recordings = Join-Path $destinationPath "dlp-$stamp.recordings.tar.sealed"
$stage = Join-Path $destinationPath ('.dlp-stage-' + [guid]::NewGuid().ToString('N'))
$stagedDump = "$stage.dump"
$stagedRecordings = "$stage.recordings"

function Send-BackupReport([string]$Status) {
    if (!$env:DLP_BACKUP_REPORT_SERVER) { return }
    & $reportTool --server $env:DLP_BACKUP_REPORT_SERVER --archive $archive --kind backup --status $Status --receipt "$archive.$Status.report.json"
    if ($LASTEXITCODE -ne 0) { throw 'Backup metadata was not acknowledged; retry the saved receipt' }
}

function Start-ArchiveProcess([string]$Program, [string]$Arguments, [switch]$ReadOutput, [switch]$WriteInput) {
    $start = New-Object Diagnostics.ProcessStartInfo
    $start.FileName = $Program
    $start.Arguments = $Arguments
    $start.WorkingDirectory = $workingPath
    $start.UseShellExecute = $false
    $start.RedirectStandardOutput = $ReadOutput.IsPresent
    $start.RedirectStandardInput = $WriteInput.IsPresent
    $encoding = $null
    if ($WriteInput) {
        # Process creates a StreamWriter for the pipe. Use a BOM-free encoding even when the host was set to Unicode.
        $utf8 = New-Object Text.UTF8Encoding $false
        if ($start.PSObject.Properties['StandardInputEncoding']) {
            $start.StandardInputEncoding = $utf8
        } elseif ([Console]::InputEncoding.GetPreamble().Length -gt 0) {
            $encoding = [Console]::InputEncoding
            [Console]::InputEncoding = $utf8
        }
    }
    try {
        return [Diagnostics.Process]::Start($start)
    } finally {
        if ($encoding) { [Console]::InputEncoding = $encoding }
    }
}

function Stop-ArchiveProcess($Process) {
    if (!$Process) { return }
    try {
        if (!$Process.HasExited) { $Process.Kill() }
        $Process.WaitForExit()
    } finally {
        $Process.Dispose()
    }
}

function Save-Archive([string]$Arguments, [string]$Target, [string]$Description) {
    $source = $null
    $encrypt = $null
    try {
        $source = Start-ArchiveProcess $dockerTool $Arguments -ReadOutput
        if ($sealing) {
            # The target is an absolute Windows file path, with no quotes or trailing separator. The key comes from the environment.
            $encrypt = Start-ArchiveProcess $reportTool ('seal --out "' + $Target + '"') -WriteInput
            $inputStream = $encrypt.StandardInput.BaseStream
            try {
                $source.StandardOutput.BaseStream.CopyTo($inputStream)
            } finally {
                $inputStream.Dispose()
            }
            $encrypt.WaitForExit()
            if ($encrypt.ExitCode -ne 0) { throw "$Description encryption failed (exit $($encrypt.ExitCode))" }
        } else {
            $output = [IO.File]::Open($Target, [IO.FileMode]::CreateNew, [IO.FileAccess]::Write)
            try {
                $source.StandardOutput.BaseStream.CopyTo($output)
            } finally {
                $output.Dispose()
            }
        }
        $source.WaitForExit()
        if ($source.ExitCode -ne 0) { throw "$Description failed (exit $($source.ExitCode))" }
        if ((Get-Item -LiteralPath $Target).Length -eq 0) { throw "$Description produced an empty archive" }
    } finally {
        try {
            Stop-ArchiveProcess $source
        } finally {
            Stop-ArchiveProcess $encrypt
        }
    }
}

if ((Test-Path -LiteralPath $archive) -or ($sealing -and (Test-Path -LiteralPath $recordings))) {
    throw "A backup with timestamp $stamp already exists"
}

$publishedRecordings = $false
try {
    Save-Archive 'compose exec -T db pg_dump -U dlp -d university_dlp -Fc' $stagedDump 'Database backup'
    if ($sealing) {
        Save-Archive 'compose exec -T app /app/dlp-backup-report pack-recordings --root /var/lib/dlp/recordings' $stagedRecordings 'Recording backup'
        # The database file is the completion marker. File.Move refuses to replace a same-stamp backup.
        [IO.File]::Move($stagedRecordings, $recordings)
        $publishedRecordings = $true
    }
    [IO.File]::Move($stagedDump, $archive)
} catch {
    if ($publishedRecordings) { Remove-Item -Force -LiteralPath $recordings }
    if (!(Test-Path -LiteralPath $archive)) {
        try { Send-BackupReport failed } catch { Write-Warning $_.Exception.Message }
    }
    throw
} finally {
    foreach ($file in @($stagedDump, "$stagedDump.partial", $stagedRecordings, "$stagedRecordings.partial")) {
        if (Test-Path -LiteralPath $file) { Remove-Item -Force -LiteralPath $file }
    }
}

Send-BackupReport succeeded
if ($sealing) {
    Write-Host "Encrypted database backup created: $archive"
    Write-Host "Encrypted recording backup created: $recordings"
} else {
    Write-Host "UNENCRYPTED database-only backup created (DLP_BACKUP_ALLOW_PLAIN=1): $archive"
}
Write-Host 'Keep the encryption keys and the backup key separately. Verify restoration before relying on this backup.'
