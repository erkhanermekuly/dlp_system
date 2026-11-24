param([string]$Destination='./data/backups')
# Backup of the University DLP database on Windows with Docker (docs/installation.md).
# With DLP_BACKUP_KEY_FILE the archive is encrypted (TZ 2.1, SC-03) into dlp-*.dump.sealed: the plain dump is copied
# from the container into the backup folder, sealed with "dlp-backup-report seal" and deleted at once. Without the
# key the script refuses to run unless DLP_BACKUP_ALLOW_PLAIN=1.
$ErrorActionPreference='Stop'
New-Item -ItemType Directory -Force $Destination | Out-Null
$stamp=Get-Date -Format 'yyyyMMdd-HHmmss'
$plain=Join-Path $Destination "dlp-$stamp.dump"
# dlp-backup-report is built from server/cmd/dlp-backup-report; by default the one in data/bin of this installation.
$reportTool=Join-Path (Split-Path $PSScriptRoot -Parent) 'data/bin/dlp-backup-report.exe'
if($env:DLP_REPORT_TOOL){$reportTool=$env:DLP_REPORT_TOOL}
$sealing=[bool]$env:DLP_BACKUP_KEY_FILE
if(!$sealing -and $env:DLP_BACKUP_ALLOW_PLAIN -ne '1'){
    throw 'Set DLP_BACKUP_KEY_FILE to the backup key (dlp-backup-report keygen --out FILE), or DLP_BACKUP_ALLOW_PLAIN=1 for an unencrypted backup.'
}
$archive=if($sealing){"$plain.sealed"}else{$plain}
function Send-BackupReport([string]$Status) {
    if(!$env:DLP_BACKUP_REPORT_SERVER){return}
    & $reportTool --server $env:DLP_BACKUP_REPORT_SERVER --archive $archive --kind backup --status $Status --receipt "$archive.$Status.report.json"
    if($LASTEXITCODE -ne 0){throw 'Backup metadata was not acknowledged; retry the saved receipt'}
}
$container=(docker compose ps -q db).Trim()
if(!$container){throw 'Database container not found'}
docker exec $container pg_dump -U dlp -d university_dlp -Fc -f /tmp/dlp-backup.dump
if($LASTEXITCODE -ne 0){Send-BackupReport failed; throw 'pg_dump failed'}
try {
    docker cp "${container}:/tmp/dlp-backup.dump" $plain
    if($LASTEXITCODE -ne 0){Send-BackupReport failed; throw 'Backup copy failed'}
    if($sealing){
        & $reportTool seal --key-file $env:DLP_BACKUP_KEY_FILE --in $plain --out $archive
        if($LASTEXITCODE -ne 0){Send-BackupReport failed; throw 'Encryption of the backup failed'}
    }
} finally {
    docker exec $container rm -f /tmp/dlp-backup.dump | Out-Null
    if($sealing -and (Test-Path $plain)){ Remove-Item -Force $plain }
}
Send-BackupReport succeeded
if($sealing){ Write-Host "Encrypted backup created: $archive" } else { Write-Host "UNENCRYPTED backup created (DLP_BACKUP_ALLOW_PLAIN=1): $archive" }
Write-Host 'Keep the encryption keys and the backup key separately. Verify restoration before relying on this backup.'
Write-Host 'Screen recordings of special control (volume "recordings") are not in this archive: they are kept 30 days by design.'
