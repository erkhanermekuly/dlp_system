#!/bin/sh
# Rehearse a paired Compose backup in a new PostgreSQL container and a new recordings directory.
set -eu
umask 077
archive="${1:?usage: restore-check.sh dlp-YYYYMMDD-HHMMSS.dump.sealed}"
case "$archive" in
    *.dump.sealed) recordings="${archive%.dump.sealed}.recordings.tar.sealed" ;;
    *) echo 'The rehearsal expects an encrypted database dump and its recordings archive.' >&2; exit 2 ;;
esac
key="${DLP_BACKUP_KEY_FILE:?Set DLP_BACKUP_KEY_FILE}"
tool="${DLP_REPORT_TOOL:-dlp-backup-report}"
server="${DLP_SERVER_TOOL:-dlp-server}"
if [ -z "${DLP_RECORDING_KEY:-}${DLP_RECORDING_KEY_FILE:-}" ]; then
    echo 'Provide the original recording encryption key in DLP_RECORDING_KEY_FILE or DLP_RECORDING_KEY.' >&2
    exit 2
fi
if [ ! -f "$archive" ] || [ ! -f "$recordings" ]; then
    echo 'Both encrypted files of the pair are required.' >&2
    exit 2
fi
command -v "$server" >/dev/null
command -v "$tool" >/dev/null
work=$(mktemp -d)
container=""
loader=""
cleanup() {
    if [ -n "$loader" ]; then
        kill "$loader" 2>/dev/null || true
        wait "$loader" 2>/dev/null || true
    fi
    if [ -n "$container" ]; then
        docker stop -t 5 "$container" >/dev/null 2>&1 || true
    fi
    rm -rf -- "$work"
}
trap cleanup EXIT
trap 'exit 1' HUP INT TERM
report() {
    if [ -n "${DLP_BACKUP_REPORT_SERVER:-}" ]; then
        "$tool" --server "$DLP_BACKUP_REPORT_SERVER" --archive "$archive" --kind restore \
            --status "$1" --verification "$2" --receipt "$archive.restore-$1.report.json"
    fi
}
fail() {
    echo "$1" >&2
    report failed "$1" || true
    exit 1
}

"$tool" unpack-recordings --key-file "$key" --in "$recordings" --out "$work/recordings" ||
    fail 'The encrypted recordings archive could not be opened.'
password=$(od -A n -N 24 -t x1 /dev/urandom | tr -d ' \n')
[ "${#password}" -eq 48 ] || fail 'Could not generate temporary PostgreSQL credentials.'
container=$(POSTGRES_PASSWORD="$password" docker run --rm -d -p 127.0.0.1::5432 \
    -e POSTGRES_USER=dlp_restore -e POSTGRES_DB=dlp_restore -e POSTGRES_PASSWORD \
    postgres:17.11-bookworm) || fail 'The isolated PostgreSQL container could not be started.'
for attempt in $(seq 1 60); do
    if docker exec "$container" pg_isready -h 127.0.0.1 -U dlp_restore -d dlp_restore >/dev/null 2>&1; then
        break
    fi
    [ "$attempt" -lt 60 ] || fail 'The isolated PostgreSQL did not become ready.'
    sleep 1
done
port=$(docker port "$container" 5432/tcp)
case "$port" in
    127.0.0.1:*) port="${port##*:}" ;;
    *) fail 'The isolated PostgreSQL port is not bound to loopback.' ;;
esac
case "$port" in
    ""|*[!0-9]*) fail 'Could not determine the isolated PostgreSQL port.' ;;
esac

mkfifo -m 600 "$work/dump"
docker exec -i "$container" pg_restore --exit-on-error --no-owner --no-privileges \
    -U dlp_restore -d dlp_restore < "$work/dump" &
loader=$!
if ! "$tool" open --key-file "$key" --in "$archive" > "$work/dump"; then
    fail 'The encrypted database dump could not be opened.'
fi
status=0
wait "$loader" || status=$?
loader=""
[ "$status" -eq 0 ] || fail 'The database dump could not be restored.'
verification=$(DATABASE_URL="postgresql://dlp_restore:$password@127.0.0.1:$port/dlp_restore" \
    DLP_RECORDINGS_DIR="$work/recordings" "$server" recordings-check) ||
    fail 'The restored database refers to missing or invalid recording data.'
printf 'Database and recordings restored successfully\n%s\n' "$verification"
report succeeded "$verification"
