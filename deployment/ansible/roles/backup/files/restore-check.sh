#!/bin/sh
# Proof that the backups restore (TZ 2.1, DP-05): run once after the installation and then every quarter by
# university-dlp-restore-check.timer, as root.
#
#   restore-check.sh <backup folder>
#
# The newest base backup is opened into a temporary folder, the archived write-ahead log is replayed over it in a
# temporary PostgreSQL (its own port and socket, nothing else touched), and the restored database is asked what the
# server needs: the version of its schema and the sealed audit log. The result goes to the console («Оперативные
# тревоги → Резервирование») as a restore check; a failure is a failure there too. The temporary copy is removed.
set -eu
umask 077
destination="${1:?usage: restore-check.sh <backup folder>}"
key="${DLP_BACKUP_KEY_FILE:?Set DLP_BACKUP_KEY_FILE}"
wal_key="${DLP_WAL_KEY_FILE:-/etc/university-dlp/wal/wal.key}"
wal_dir="${DLP_WAL_DIR:-/var/backups/university-dlp-wal}"
tool="${DLP_REPORT_TOOL:-/usr/local/bin/dlp-backup-report}"
database="${DLP_DB_NAME:-university_dlp}"
port="${DLP_RESTORE_PORT:-55999}"
bindir=$(ls -d /usr/lib/postgresql/*/bin 2>/dev/null | sort -V | tail -n 1)
[ -n "$bindir" ] || bindir=/usr/bin

base=$(ls -1t "$destination"/base-*.tar.sealed 2>/dev/null | head -n 1)
report() {
    if [ -n "${DLP_BACKUP_REPORT_SERVER:-}" ] && [ -n "$base" ]; then
        "$tool" --server "$DLP_BACKUP_REPORT_SERVER" --archive "$base" --kind restore --status "$1" \
            --verification "$2" --receipt "$base.restore-$1.report.json" || true
    fi
}
if [ -z "$base" ]; then
    echo "No base backup in $destination: run the backup first." >&2
    exit 1
fi

work=$(mktemp -d /var/tmp/dlp-restore-XXXXXX)
cleanup() {
    setpriv --reuid=postgres --regid=postgres --clear-groups "$bindir/pg_ctl" -D "$work/data" -m immediate stop >/dev/null 2>&1 || true
    rm -rf "$work"
}
trap cleanup EXIT
chown postgres:postgres "$work"
mkdir "$work/data"
chown postgres:postgres "$work/data"
chmod 0700 "$work/data"
if ! "$tool" open --key-file "$key" --in "$base" --out "$work/base.tar"; then
    report failed "the base backup could not be opened with the backup key"
    exit 1
fi
tar -xf "$work/base.tar" -C "$work/data"
rm -f "$work/base.tar"
# Debian and Ubuntu keep the configuration in /etc/postgresql, outside the copied folder: the temporary server needs
# only the defaults and its own account.
[ -f "$work/data/postgresql.conf" ] || : > "$work/data/postgresql.conf"
printf 'local all postgres peer\n' > "$work/data/pg_hba.conf"
: > "$work/data/pg_ident.conf"
# Replay the archived log over the copy: each segment is opened with the WAL key as PostgreSQL asks for it.
cat >> "$work/data/postgresql.auto.conf" <<EOF
port = $port
listen_addresses = ''
unix_socket_directories = '$work'
archive_mode = off
restore_command = '$tool open --key-file $wal_key --in $wal_dir/%f.sealed --out %p'
recovery_target_action = 'promote'
EOF
touch "$work/data/recovery.signal"
chown -R postgres:postgres "$work/data"
if ! setpriv --reuid=postgres --regid=postgres --clear-groups "$bindir/pg_ctl" -D "$work/data" -l "$work/postgres.log" -w -t 600 start >/dev/null; then
    tail -n 20 "$work/postgres.log" >&2 || true
    report failed "the restored copy did not start"
    exit 1
fi
ask() { setpriv --reuid=postgres --regid=postgres --clear-groups psql -X -q -tA -h "$work" -p "$port" -d "$database" -c "$1"; }
for _ in $(seq 1 600); do
    [ "$(ask 'SELECT pg_is_in_recovery()' 2>/dev/null)" = "f" ] && break
    sleep 1
done
schema=$(ask 'SELECT max(version) FROM schema_version' 2>/dev/null || echo "")
records=$(ask 'SELECT count(*) FROM audit_log' 2>/dev/null || echo "")
replayed=$(ask "SELECT to_char(pg_last_xact_replay_timestamp() AT TIME ZONE 'UTC', 'YYYY-MM-DD HH24:MI')" 2>/dev/null || echo "")
if [ -z "$schema" ] || [ -z "$records" ]; then
    report failed "the restored database does not answer"
    exit 1
fi
summary="restored from $(basename "$base") with the archived log up to ${replayed:-the end of the copy}: schema $schema, audit records $records"
echo "Restore check passed: $summary"
report succeeded "$summary"
