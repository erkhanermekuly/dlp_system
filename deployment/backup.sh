#!/bin/sh
set -eu
umask 077
mkdir -p "${1:-./data/backups}"
archive="${1:-./data/backups}/dlp-$(date -u +%Y%m%d-%H%M%S).dump"
report_result() {
    if [ -n "${DLP_BACKUP_REPORT_SERVER:-}" ]; then
        # dlp-backup-report is built from server/cmd/dlp-backup-report (also inside the server image).
        "${DLP_REPORT_TOOL:-dlp-backup-report}" \
            --server "$DLP_BACKUP_REPORT_SERVER" --archive "$archive" --kind backup \
            --status "$1" --receipt "$archive.$1.report.json"
    fi
}
if docker compose exec -T db pg_dump -U dlp -d university_dlp -Fc > "$archive"; then
    report_result succeeded
else
    report_result failed || true
    echo 'Database backup failed; any partial file is not a usable backup.' >&2
    exit 1
fi
echo 'Database backup created. Back up encryption keys/configuration separately; test restore in isolation.'
echo 'Screen recordings of special control (volume "recordings") are not in this archive: they are kept 30 days by design.'
