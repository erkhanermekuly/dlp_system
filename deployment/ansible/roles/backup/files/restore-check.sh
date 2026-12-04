#!/bin/sh
# Proof that the backups restore (TZ 2.1, DP-05): run once after the installation and then every quarter by
# university-dlp-restore-check.timer, as root.
#
#   restore-check.sh <backup folder>
#
# Replay the physical backup and WAL when configured, then restore the newest completed logical pair into a
# separate database and check every recording reference. The temporary PostgreSQL has only a private Unix socket.
set -eu
umask 077
destination="${1:?usage: restore-check.sh <backup folder>}"
key="${DLP_BACKUP_KEY_FILE:?Set DLP_BACKUP_KEY_FILE}"
wal_key="${DLP_WAL_KEY_FILE:-/etc/university-dlp/wal/wal.key}"
wal_dir="${DLP_WAL_DIR-/var/backups/university-dlp-wal}"
tool="${DLP_REPORT_TOOL:-/usr/local/bin/dlp-backup-report}"
server="${DLP_SERVER_TOOL:-/usr/local/bin/dlp-server}"
recording_key="${DLP_RECORDING_KEY_FILE:-}"
database="${DLP_DB_NAME:-university_dlp}"
port="${DLP_RESTORE_PORT:-55999}"
bindir=$(ls -d /usr/lib/postgresql/*/bin 2>/dev/null | sort -V | tail -n 1)
[ -n "$bindir" ] || bindir=/usr/bin

exec 9>"$destination/.backup.lock"
flock 9
base=
pair=
if [ -n "$wal_dir" ]; then
    base=$(ls -1t "$destination"/base-*.tar.sealed 2>/dev/null | head -n 1)
fi
if [ -n "$recording_key" ]; then
    for candidate in "$destination"/dlp-*.dump.sealed; do
        if [ -f "$candidate" ] && [ -f "${candidate%.dump.sealed}.recordings.tar.sealed" ]; then
            pair="$candidate"
        fi
    done
fi
report_archive=${pair:-${base:-$destination/restore-missing.dump.sealed}}
report() {
    if [ -n "${DLP_BACKUP_REPORT_SERVER:-}" ]; then
        "$tool" --server "$DLP_BACKUP_REPORT_SERVER" --archive "$report_archive" --kind restore --status "$1" \
            --verification "$2" --receipt "$report_archive.restore-$1.report.json" || true
    fi
}
run_pg() { setpriv --reuid=postgres --regid=postgres --clear-groups "$@"; }
work=
opener=
stage="restore setup failed"
cleanup() {
    status=$?
    if [ -n "$opener" ]; then
        kill "$opener" 2>/dev/null || true
        wait "$opener" 2>/dev/null || true
    fi
    if [ -n "$work" ]; then
        run_pg "$bindir/pg_ctl" -D "$work/data" -m immediate stop >/dev/null 2>&1 || true
        if [ -f "$work/wal-open-failed" ]; then
            stage="an existing WAL archive could not be authenticated or opened"
        fi
        rm -rf "$work"
    fi
    if [ "$status" -ne 0 ]; then
        echo "Restore check failed: $stage." >&2
        report failed "$stage"
    fi
}
trap cleanup EXIT
trap 'exit 1' HUP INT TERM
if [ -n "$wal_dir" ] && [ -z "$base" ]; then
    stage="no physical base backup was found"
    exit 1
fi
if [ -n "$recording_key" ] && [ -z "$pair" ]; then
    stage="no completed database and recordings pair was found"
    exit 1
fi
if [ -z "$base" ] && [ -z "$pair" ]; then
    stage="no restore mode was configured"
    exit 1
fi

work=$(mktemp -d /var/tmp/dlp-restore-XXXXXX)
chown postgres:postgres "$work"
if [ -n "$base" ]; then
    stage="the physical base backup could not be opened or extracted"
    mkdir -m 0700 "$work/data"
    "$tool" open --key-file "$key" --in "$base" --out "$work/base.tar"
    tar -xf "$work/base.tar" -C "$work/data"
    rm -f "$work/base.tar" "$work/data/standby.signal"
    touch "$work/data/recovery.signal"
else
    stage="the isolated PostgreSQL instance could not be initialized"
    run_pg "$bindir/initdb" -D "$work/data" --no-locale -E UTF8 >/dev/null
fi
# The isolated socket permits the postgres OS user and the root verification process. The recording key stays
# with root. Debian and Ubuntu keep postgresql.conf outside the source data directory, so it may be absent here.
stage="the isolated PostgreSQL instance could not be started"
[ -f "$work/data/postgresql.conf" ] || : > "$work/data/postgresql.conf"
printf 'local all postgres peer map=backup_check\n' > "$work/data/pg_hba.conf"
printf 'backup_check postgres postgres\nbackup_check root postgres\n' > "$work/data/pg_ident.conf"
cat >> "$work/data/postgresql.auto.conf" <<EOF
data_directory = '$work/data'
hba_file = '$work/data/pg_hba.conf'
ident_file = '$work/data/pg_ident.conf'
external_pid_file = ''
port = $port
listen_addresses = ''
unix_socket_directories = '$work'
unix_socket_permissions = 0700
archive_mode = off
primary_conninfo = ''
EOF
if [ -n "$base" ]; then
    # PostgreSQL treats a missing WAL file as the normal end of the archive. Record a different failure when
    # the archive file exists but cannot be read, so restoring only to the previous segment cannot pass the drill.
    export DLP_DRILL_WAL_DIR="$wal_dir" DLP_DRILL_WAL_KEY="$wal_key" DLP_DRILL_WAL_TOOL="$tool"
    export DLP_DRILL_WAL_FAILURE="$work/wal-open-failed"
    cat >> "$work/data/postgresql.auto.conf" <<'EOF'
restore_command = 'p="$DLP_DRILL_WAL_DIR/%f.sealed"; if [ ! -e "$p" ] && [ ! -L "$p" ]; then exit 1; fi; if [ -L "$p" ] || ! "$DLP_DRILL_WAL_TOOL" open --key-file "$DLP_DRILL_WAL_KEY" --in "$p" --out "%p"; then : > "$DLP_DRILL_WAL_FAILURE"; exit 1; fi'
recovery_target_action = 'promote'
EOF
fi
chown -R postgres:postgres "$work/data"
if ! run_pg "$bindir/pg_ctl" -D "$work/data" -l "$work/postgres.log" -w -t 600 start >/dev/null; then
    tail -n 20 "$work/postgres.log" >&2 || true
    exit 1
fi
ask() { run_pg "$bindir/psql" -X -q -tA -h "$work" -p "$port" -d "$1" -c "$2"; }

summary=
if [ -n "$base" ]; then
    stage="the isolated physical database did not finish recovery"
    recovered=
    for _ in $(seq 1 600); do
        if [ "$(ask "$database" 'SELECT pg_is_in_recovery()' 2>/dev/null)" = f ]; then
            recovered=1
            break
        fi
        sleep 1
    done
    [ -n "$recovered" ] || exit 1
    [ ! -f "$work/wal-open-failed" ] || exit 1
    stage="the recovered physical database does not expose its schema and audit rows"
    schema=$(ask "$database" 'SELECT max(version) FROM schema_version')
    records=$(ask "$database" 'SELECT count(*) FROM audit_log')
    [ -n "$schema" ] && [ -n "$records" ] || exit 1
    replayed=$(ask "$database" "SELECT to_char(pg_last_xact_replay_timestamp() AT TIME ZONE 'UTC', 'YYYY-MM-DD HH24:MI')")
    summary="Physical $(basename "$base"): schema $schema, audit rows $records, recovery transaction ${replayed:-timestamp unavailable} UTC. "
fi

if [ -n "$pair" ]; then
    logical_db="dlp_restore_${work##*-}"
    stage="the paired logical database dump could not be restored"
    run_pg "$bindir/createdb" -h "$work" -p "$port" "$logical_db"
    mkfifo -m 600 "$work/logical.dump"
    "$tool" open --key-file "$key" --in "$pair" > "$work/logical.dump" &
    opener=$!
    restored=0
    run_pg "$bindir/pg_restore" -h "$work" -p "$port" --exit-on-error --no-owner --no-privileges \
        -d "$logical_db" < "$work/logical.dump" || restored=$?
    if [ "$restored" -ne 0 ]; then
        kill "$opener" 2>/dev/null || true
    fi
    opened=0
    wait "$opener" || opened=$?
    opener=
    rm -f "$work/logical.dump"
    [ "$opened" -eq 0 ] && [ "$restored" -eq 0 ] || exit 1
    stage="the paired recordings archive could not be opened or extracted"
    "$tool" unpack-recordings --key-file "$key" --in "${pair%.dump.sealed}.recordings.tar.sealed" --out "$work/recordings"
    stage="the restored database and its recording files did not pass verification"
    DATABASE_URL="postgresql://postgres@/$logical_db?host=$work&port=$port" DLP_RECORDINGS_DIR="$work/recordings" \
        DLP_RECORDING_KEY_FILE="$recording_key" "$server" recordings-check
    summary="${summary}Logical $(basename "$pair"): restored database and verified its paired recording references."
fi

echo "Restore check passed: $summary"
report succeeded "$summary"
