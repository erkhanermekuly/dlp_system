#!/bin/sh
# Continuous archiving of the write-ahead log of PostgreSQL (TZ 2.1, DP-03). PostgreSQL runs this, as the postgres
# account, for every finished segment of its log (archive_command, set by the installation):
#
#   wal-archive.sh <path of the segment> <name of the segment>
#
# The segment is sealed with the WAL key (readable by postgres only) into the WAL folder: <name>.sealed. With the daily
# base backup (backup.sh) it lets the database be restored to any moment, not only to the night of the last copy.
# A segment that is already there is not written again: PostgreSQL repeats the command after a crash.
set -eu
umask 077
source_path="${1:?usage: wal-archive.sh <path> <name>}"
name="${2:?usage: wal-archive.sh <path> <name>}"
folder="${DLP_WAL_DIR:-/var/backups/university-dlp-wal}"
key="${DLP_WAL_KEY_FILE:-/etc/university-dlp/wal/wal.key}"
tool="${DLP_REPORT_TOOL:-/usr/local/bin/dlp-backup-report}"
target="$folder/$name.sealed"
if [ -f "$target" ]; then
    exit 0
fi
"$tool" seal --key-file "$key" --in "$source_path" --out "$target.part"
mv "$target.part" "$target"
