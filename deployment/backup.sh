#!/bin/sh
set -eu
umask 077
mkdir -p "${1:-./data/backups}"
archive="${1:-./data/backups}/dlp-$(date -u +%Y%m%d-%H%M%S).dump"
report_result() {
    if [ -n "${DLP_BACKUP_REPORT_SERVER:-}" ]; then
        PYTHONPATH=backend "${DLP_REPORT_PYTHON:-python3}" -m app.backup_report \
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
