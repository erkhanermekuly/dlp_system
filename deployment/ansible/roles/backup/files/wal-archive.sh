#!/bin/bash
# Continuous archiving of the write-ahead log of PostgreSQL (TZ 2.1, DP-03). PostgreSQL runs this, as the postgres
# account, for every finished segment of its log (archive_command, set by the installation):
#
#   wal-archive.sh <path of the segment> <name of the segment>
#
# The segment is sealed with the WAL key (readable by postgres only) into the WAL folder: <name>.sealed. With the daily
# base backup (backup.sh) it lets the database be restored to any moment, not only to the night of the last copy.
# PostgreSQL may retry after a crash. Only an existing archive with identical, authenticated contents is accepted.
set -euo pipefail
umask 077
source_path="${1:?usage: wal-archive.sh <path> <name>}"
name="${2:?usage: wal-archive.sh <path> <name>}"
folder="${DLP_WAL_DIR:-/var/backups/university-dlp-wal}"
key="${DLP_WAL_KEY_FILE:-/etc/university-dlp/wal/wal.key}"
tool="${DLP_REPORT_TOOL:-/usr/local/bin/dlp-backup-report}"
case "$name" in
    *[!A-Za-z0-9._-]*) echo "Invalid WAL archive name." >&2; exit 2 ;;
esac
target="$folder/$name.sealed"
exec 9>"$folder/.archive.lock"
flock 9
if [ -e "$target" ] || [ -L "$target" ]; then
    if [ ! -f "$target" ] || [ -L "$target" ] || ! "$tool" open --key-file "$key" --in "$target" | cmp -s -- "$source_path" -; then
        echo "Existing WAL archive does not match its source segment: $name." >&2
        exit 1
    fi
    sync -- "$target" "$folder"
    exit
fi

staged=$(mktemp "$folder/.wal-XXXXXX")
trap 'rm -f -- "$staged" "$staged.partial"' EXIT
trap 'exit 1' HUP INT TERM
"$tool" seal --key-file "$key" --in "$source_path" --out "$staged"
sync -- "$staged"
mv -- "$staged" "$target"
sync -- "$folder"
