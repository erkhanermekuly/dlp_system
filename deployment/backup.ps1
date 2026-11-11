param([string]$Destination='./data/backups')
$ErrorActionPreference='Stop'
New-Item -ItemType Directory -Force $Destination | Out-Null
$stamp=Get-Date -Format 'yyyyMMdd-HHmmss'
$archive=Join-Path $Destination "dlp-$stamp.dump"
function Send-BackupReport([string]$Status) {
    if(!$env:DLP_BACKUP_REPORT_SERVER){return}
    # dlp-backup-report собирается из server/cmd/dlp-backup-report; по умолчанию берётся из data/bin этой установки.
    $reportTool=Join-Path (Split-Path $PSScriptRoot -Parent) 'data/bin/dlp-backup-report.exe'
    if($env:DLP_REPORT_TOOL){$reportTool=$env:DLP_REPORT_TOOL}
    & $reportTool --server $env:DLP_BACKUP_REPORT_SERVER --archive $archive --kind backup --status $Status --receipt "$archive.$Status.report.json"
    if($LASTEXITCODE -ne 0){throw 'Backup metadata was not acknowledged; retry the saved receipt'}
}
$container=(docker compose ps -q db).Trim()
if(!$container){throw 'Database container not found'}
docker exec $container pg_dump -U dlp -d university_dlp -Fc -f /tmp/dlp-backup.dump
if($LASTEXITCODE -ne 0){Send-BackupReport failed; throw 'pg_dump failed'}
docker cp "${container}:/tmp/dlp-backup.dump" $archive
if($LASTEXITCODE -ne 0){Send-BackupReport failed; throw 'Backup copy failed'}
docker exec $container rm /tmp/dlp-backup.dump
Send-BackupReport succeeded
Write-Host 'Backup copied. Store encrypted configuration and MFA key separately. Verify restoration before relying on this backup.'
Write-Host 'Screen recordings of special control (volume "recordings") are not in this archive: they are kept 30 days by design.'
