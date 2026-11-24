#!/bin/sh
# Backup of the University DLP database (docs/installation.md, "Резервное копирование").
#
# With DLP_BACKUP_KEY_FILE the archive is encrypted (ТЗ 2.1, SC-03): pg_dump streams through a named pipe into
# "dlp-backup-report seal", so the plain dump never reaches the disk; the archive is dlp-*.dump.sealed.
# Make the key once with "dlp-backup-report keygen --out /etc/university-dlp/backup.key" and keep a copy of it apart
# from the backups. Without the key the script refuses to run unless DLP_BACKUP_ALLOW_PLAIN=1 says otherwise.
set -eu
umask 077
destination="${1:-./data/backups}"
mkdir -p "$destination"
tool="${DLP_REPORT_TOOL:-dlp-backup-report}"
archive="$destination/dlp-$(date -u +%Y%m%d-%H%M%S).dump"
report_result() {
    if [ -n "${DLP_BACKUP_REPORT_SERVER:-}" ]; then
        # dlp-backup-report is built from server/cmd/dlp-backup-report (also inside the server image).
        "$tool" --server "$DLP_BACKUP_REPORT_SERVER" --archive "$archive" --kind backup \
            --status "$1" --receipt "$archive.$1.report.json"
    fi
}
dump() { docker compose exec -T db pg_dump -U dlp -d university_dlp -Fc; }

if [ -n "${DLP_BACKUP_KEY_FILE:-}" ]; then
    archive="$archive.sealed"
    work=$(mktemp -d)
    pipe="$work/dump"
    mkfifo -m 600 "$pipe"
    dump > "$pipe" &
    dumper=$!
    sealed=0
    "$tool" seal --key-file "$DLP_BACKUP_KEY_FILE" --in "$pipe" --out "$archive" || sealed=$?
    dumped=0
    wait "$dumper" || dumped=$?
    rm -rf "$work"
    if [ "$dumped" -ne 0 ] || [ "$sealed" -ne 0 ]; then
        rm -f "$archive"
        report_result failed || true
        echo "Database backup failed (pg_dump $dumped, encryption $sealed); nothing usable was kept." >&2
        exit 1
    fi
    echo "Encrypted database backup created: $archive"
elif [ "${DLP_BACKUP_ALLOW_PLAIN:-}" = "1" ]; then
    if ! dump > "$archive"; then
        rm -f "$archive"
        report_result failed || true
        echo 'Database backup failed; any partial file is not a usable backup.' >&2
        exit 1
    fi
    echo "UNENCRYPTED database backup created (DLP_BACKUP_ALLOW_PLAIN=1): $archive"
else
    echo 'Set DLP_BACKUP_KEY_FILE to the backup key (dlp-backup-report keygen --out FILE), or DLP_BACKUP_ALLOW_PLAIN=1 for an unencrypted backup.' >&2
    exit 2
fi
report_result succeeded
echo 'Back up the encryption keys and the backup key separately; test restore in isolation.'
echo 'Screen recordings of special control (volume "recordings") are not in this archive: they are kept 30 days by design.'
