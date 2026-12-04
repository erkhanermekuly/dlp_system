#!/bin/sh
# Encrypted backup of the University DLP database and recordings, native installation (TZ 2.1, SC-03). The Docker variant is
# deployment/backup.sh; this one is started by university-dlp-backup.service (daily timer) as root.
#
#   backup.sh <folder>
#
# Database and recording streams are sealed before publication. The dump is published last to mark a finished pair.
# Environment: DLP_BACKUP_KEY_FILE (required), DLP_DB_NAME, DLP_BACKUP_KEEP_DAYS (0 = keep all),
# DLP_RECORDINGS_DIR and DLP_RECORDINGS_USER (for the recording archive),
# DLP_BACKUP_REPORT_SERVER + DLP_BACKUP_REPORT_TOKEN_FILE (the result is reported to the console), DLP_REPORT_TOOL.
set -eu
umask 077
destination="${1:?usage: backup.sh <folder>}"
key="${DLP_BACKUP_KEY_FILE:?Set DLP_BACKUP_KEY_FILE to the backup key}"
database="${DLP_DB_NAME:-university_dlp}"
keep_days="${DLP_BACKUP_KEEP_DAYS:-0}"
tool="${DLP_REPORT_TOOL:-/usr/local/bin/dlp-backup-report}"
recordings="${DLP_RECORDINGS_DIR:-}"
recordings_user="${DLP_RECORDINGS_USER:-university-dlp}"
mkdir -p "$destination"
exec 9>"$destination/.backup.lock"
flock 9
stamp=$(date -u +%Y%m%d-%H%M%S)
archive="$destination/dlp-$stamp.dump.sealed"
media="$destination/dlp-$stamp.recordings.tar.sealed"

report_result() {
    if [ -n "${DLP_BACKUP_REPORT_SERVER:-}" ]; then
        "$tool" --server "$DLP_BACKUP_REPORT_SERVER" --archive "$archive" --kind backup \
            --status "$1" --receipt "$archive.$1.report.json"
    fi
}

if [ -e "$archive" ] || [ -e "$media" ]; then
    echo "A backup already exists for $stamp." >&2
    exit 1
fi
work=$(mktemp -d "$destination/.dlp-backup-XXXXXX")
streams=
producer=
media_published=
cleanup() {
    if [ -n "$producer" ]; then
        kill "$producer" 2>/dev/null || true
        wait "$producer" 2>/dev/null || true
    fi
    if [ -n "$media_published" ] && [ ! -f "$archive" ]; then
        rm -f "$media"
    fi
    if [ -n "$streams" ]; then
        rm -rf "$streams"
    fi
    rm -rf "$work"
}
trap cleanup EXIT
trap 'exit 1' HUP INT TERM
streams=$(mktemp -d)
pipe="$streams/payload"
mkfifo -m 600 "$pipe"

seal_archive() {
    staged="$work/$1"
    shift
    "$@" > "$pipe" &
    producer=$!
    sealed=0
    "$tool" seal --key-file "$key" --in "$pipe" --out "$staged" || sealed=$?
    if [ "$sealed" -ne 0 ]; then
        # The producer might still be waiting to open the FIFO if seal failed before opening the input.
        kill "$producer" 2>/dev/null || true
    fi
    produced=0
    wait "$producer" || produced=$?
    producer=
    if [ "$sealed" -ne 0 ] || [ "$produced" -ne 0 ]; then
        echo "Backup stream failed for $(basename "$staged") (producer $produced, encryption $sealed)." >&2
        return 1
    fi
}

fail_backup() {
    report_result failed || true
    exit 1
}

seal_archive db.dump.sealed setpriv --reuid=postgres --regid=postgres --clear-groups \
    pg_dump -h /var/run/postgresql -d "$database" -Fc || fail_backup
if [ -n "$recordings" ]; then
    seal_archive recordings.tar.sealed setpriv --reuid="$recordings_user" --regid="$recordings_user" --clear-groups \
        "$tool" pack-recordings --root "$recordings" || fail_backup
    mv "$work/recordings.tar.sealed" "$media" || fail_backup
    media_published=1
fi
mv "$work/db.dump.sealed" "$archive" || fail_backup
echo "Encrypted database backup created: $archive ($(du -h "$archive" | cut -f1))"
if [ -n "$media_published" ]; then
    echo "Paired recordings archive created: $media ($(du -h "$media" | cut -f1))"
fi

# DP-03: the daily full physical copy (base backup). With the archived write-ahead log (wal-archive.sh) it restores
# the database to any moment after it; restore-check.sh proves it every quarter.
if [ -n "${DLP_WAL_DIR:-}" ]; then
    base="$destination/base-$stamp.tar.sealed"
    if [ -e "$base" ]; then
        echo "A physical backup already exists for $stamp." >&2
        fail_backup
    fi
    seal_archive base.tar.sealed setpriv --reuid=postgres --regid=postgres --clear-groups \
        pg_basebackup -h /var/run/postgresql -D - -Ft -X fetch --checkpoint=fast || fail_backup
    mv "$work/base.tar.sealed" "$base" || fail_backup
    echo "Encrypted base backup created: $base ($(du -h "$base" | cut -f1))"
    if [ "$keep_days" -gt 0 ]; then
        find "$destination" -maxdepth 1 -type f -name 'base-*.tar.sealed' -mtime +"$keep_days" -print -delete
        # The log older than the oldest kept base backup restores nothing any more (a day of margin is kept).
        # The folder belongs to PostgreSQL alone (this service keeps no right to read other accounts' folders).
        oldest=$(ls -1tr "$destination"/base-*.tar.sealed 2>/dev/null | head -n 1)
        if [ -n "$oldest" ]; then
            setpriv --reuid=postgres --regid=postgres --clear-groups \
                find "$DLP_WAL_DIR" -maxdepth 1 -type f -name '*.sealed' ! -newermt "@$(( $(stat -c %Y "$oldest") - 86400 ))" -delete
        fi
    fi
fi

if [ "$keep_days" -gt 0 ]; then
    find "$destination" -maxdepth 1 -type f -name 'dlp-*.dump.sealed' -mtime +"$keep_days" -exec sh -c '
        for dump do
            stem=${dump%.dump.sealed}
            rm -f "$dump" "$stem.recordings.tar.sealed" "$dump.succeeded.report.json" "$dump.failed.report.json" \
                "$dump.restore-succeeded.report.json" "$dump.restore-failed.report.json" || exit
        done
    ' sh {} +
    find "$destination" -maxdepth 1 -type f -name 'dlp-*.recordings.tar.sealed' -mtime +"$keep_days" -exec sh -c '
        for media do
            [ -f "${media%.recordings.tar.sealed}.dump.sealed" ] || rm -f "$media" || exit
        done
    ' sh {} +
fi
if ! report_result succeeded; then
    echo "The backup is made, but the console was not told about it (is university-dlp running?)." >&2
    exit 3
fi
