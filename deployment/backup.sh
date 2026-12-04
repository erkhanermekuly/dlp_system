#!/bin/sh
# Paired backup of the University DLP database and server recordings.
#
# With DLP_BACKUP_KEY_FILE the archive is encrypted (ТЗ 2.1, SC-03): pg_dump streams through a named pipe into
# "dlp-backup-report seal". The sealed recordings have the same stem with a .recordings.tar.sealed suffix.
# Make the key once with "dlp-backup-report keygen --out /etc/university-dlp/backup.key" and keep a copy of it apart
# from the backups. Without the key the script refuses to run unless DLP_BACKUP_ALLOW_PLAIN=1 says otherwise.
set -eu
umask 077
destination="${1:-./data/backups}"
mkdir -p "$destination"
tool="${DLP_REPORT_TOOL:-dlp-backup-report}"
archive="$destination/dlp-$(date -u +%Y%m%d-%H%M%S).dump"
recordings=""
published_recordings=0
committed=0
producer=""
report_result() {
    if [ -n "${DLP_BACKUP_REPORT_SERVER:-}" ]; then
        # dlp-backup-report is built from server/cmd/dlp-backup-report (also inside the server image).
        "$tool" --server "$DLP_BACKUP_REPORT_SERVER" --archive "$archive" --kind backup \
            --status "$1" --receipt "$archive.$1.report.json"
    fi
}
dump() { docker compose exec -T db pg_dump -U dlp -d university_dlp -Fc; }
pack_recordings() { docker compose exec -T app /app/dlp-backup-report pack-recordings --root /var/lib/dlp/recordings; }

if [ -n "${DLP_BACKUP_KEY_FILE:-}" ]; then
    recordings="${archive%.dump}.recordings.tar.sealed"
    archive="$archive.sealed"
elif [ "${DLP_BACKUP_ALLOW_PLAIN:-}" != "1" ]; then
    echo 'Set DLP_BACKUP_KEY_FILE, or DLP_BACKUP_ALLOW_PLAIN=1 for a database-only plaintext backup.' >&2
    exit 2
fi
if [ -e "$archive" ] || { [ -n "$recordings" ] && [ -e "$recordings" ]; }; then
    echo 'An archive with this timestamp already exists.' >&2
    exit 1
fi
work=$(mktemp -d "$destination/.dlp-backup.XXXXXX")
streams=""
cleanup() {
    if [ -n "$producer" ]; then
        kill "$producer" 2>/dev/null || true
        wait "$producer" 2>/dev/null || true
    fi
    if [ "$published_recordings" -eq 1 ] && [ "$committed" -eq 0 ]; then
        rm -f -- "$recordings"
    fi
    if [ -n "$streams" ]; then
        rm -rf -- "$streams"
    fi
    rm -rf -- "$work"
}
trap cleanup EXIT
trap 'exit 1' HUP INT TERM

seal_stream() {
    output=$1
    shift
    pipe="$streams/${output##*/}.pipe"
    mkfifo -m 600 "$pipe" || return 1
    "$@" > "$pipe" &
    producer=$!
    # Open the FIFO before the tool validates the key, so early errors cannot strand the producer in open().
    status=0
    "$tool" seal --key-file "$DLP_BACKUP_KEY_FILE" --out "$output" < "$pipe" || status=$?
    if [ "$status" -ne 0 ]; then
        kill "$producer" 2>/dev/null || true
    fi
    wait "$producer" || status=1
    producer=""
    return "$status"
}

publish() {
    # Linux mv -n may return success when the destination exists. Verify the staged file was moved.
    mv -T -n -- "$1" "$2" && [ ! -e "$1" ]
}

if [ -n "$recordings" ]; then
    streams=$(mktemp -d)
    if ! seal_stream "$work/database" dump || ! seal_stream "$work/recordings" pack_recordings; then
        report_result failed || true
        echo 'Encrypted backup failed while reading or sealing the database or recordings.' >&2
        exit 1
    fi
    # Publish the dump last. Its presence marks the two archives as a pair.
    if ! publish "$work/recordings" "$recordings"; then
        echo "Cannot publish recordings archive: $recordings" >&2
        exit 1
    fi
    published_recordings=1
    if ! publish "$work/database" "$archive"; then
        echo "Cannot publish database archive: $archive" >&2
        exit 1
    fi
    committed=1
    printf 'Encrypted backup created\n%s\n%s\n' "$archive" "$recordings"
else
    if ! dump > "$work/database"; then
        report_result failed || true
        echo 'Database backup failed.' >&2
        exit 1
    fi
    if ! publish "$work/database" "$archive"; then
        echo "Cannot publish database archive: $archive" >&2
        exit 1
    fi
    echo "Plaintext database-only backup created: $archive"
fi
report_result succeeded
echo 'Keep copies of the encryption keys and the backup key separately. Verify the pair with deployment/restore-check.sh.'
