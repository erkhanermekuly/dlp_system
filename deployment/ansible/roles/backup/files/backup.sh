#!/bin/sh
# Encrypted backup of the University DLP database, native installation (TZ 2.1, SC-03). The Docker variant is
# deployment/backup.sh; this one is started by university-dlp-backup.service (daily timer) as root.
#
#   backup.sh <folder>
#
# pg_dump runs as the postgres account over the local socket and streams through a named pipe into
# "dlp-backup-report seal", so the plain dump never reaches the disk: dlp-YYYYMMDD-HHMMSS.dump.sealed.
# Environment: DLP_BACKUP_KEY_FILE (required), DLP_DB_NAME, DLP_BACKUP_KEEP_DAYS (0 = keep all),
# DLP_BACKUP_REPORT_SERVER + DLP_BACKUP_REPORT_TOKEN_FILE (the result is reported to the console), DLP_REPORT_TOOL.
set -eu
umask 077
destination="${1:?usage: backup.sh <folder>}"
key="${DLP_BACKUP_KEY_FILE:?Set DLP_BACKUP_KEY_FILE to the backup key}"
database="${DLP_DB_NAME:-university_dlp}"
keep_days="${DLP_BACKUP_KEEP_DAYS:-0}"
tool="${DLP_REPORT_TOOL:-/usr/local/bin/dlp-backup-report}"
mkdir -p "$destination"
archive="$destination/dlp-$(date -u +%Y%m%d-%H%M%S).dump.sealed"

report_result() {
    if [ -n "${DLP_BACKUP_REPORT_SERVER:-}" ]; then
        "$tool" --server "$DLP_BACKUP_REPORT_SERVER" --archive "$archive" --kind backup \
            --status "$1" --receipt "$archive.$1.report.json"
    fi
}

work=$(mktemp -d)
pipe="$work/dump"
mkfifo -m 600 "$pipe"
setpriv --reuid=postgres --regid=postgres --clear-groups \
    pg_dump -h /var/run/postgresql -d "$database" -Fc > "$pipe" &
dumper=$!
sealed=0
"$tool" seal --key-file "$key" --in "$pipe" --out "$archive" || sealed=$?
dumped=0
wait "$dumper" || dumped=$?
rm -rf "$work"
if [ "$dumped" -ne 0 ] || [ "$sealed" -ne 0 ]; then
    rm -f "$archive"
    report_result failed || true
    echo "Database backup failed (pg_dump $dumped, encryption $sealed); nothing usable was kept." >&2
    exit 1
fi
echo "Encrypted database backup created: $archive ($(du -h "$archive" | cut -f1))"

if [ "$keep_days" -gt 0 ]; then
    find "$destination" -maxdepth 1 -type f -name 'dlp-*.dump.sealed*' -mtime +"$keep_days" -print -delete
fi
if ! report_result succeeded; then
    echo "The backup is made, but the console was not told about it (is university-dlp running?)." >&2
    exit 3
fi
