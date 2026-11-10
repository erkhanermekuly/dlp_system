"""Backup and restore check on the database left by load_profile.py.

pg_dump (custom format) -> new database -> pg_restore, then: row counts of every table match, the audit
chain verifies, the encrypted evidence decrypts with the separately kept key, and the API serves the
restored data. Measures the time of each step (the restore time is the database part of RTO).

    python backend/tests/backup_restore_check.py    # reads/writes data/ unless DLP_LOAD_OUTPUT is set
"""

import hashlib
import json
import os
import subprocess
import sys
import time
from pathlib import Path

import psycopg
from sqlalchemy.engine import URL

root = Path(__file__).resolve().parents[2]
output = Path(os.getenv("DLP_LOAD_OUTPUT", root / "data"))
password = (root / "data/local-admin.txt").read_text().strip()
env = os.environ | {"PGPASSWORD": password}
binary = root / "data/postgresql/pgsql/bin"
dump = output / "load-backup.dump"
PG_PORT = os.getenv("DLP_TEST_PG_PORT", "55432")
args = ["-h", "127.0.0.1", "-p", PG_PORT, "-U", "dlp_test"]
source = json.loads((output / "load-report.json").read_text())["profile"]["database_name"]


def connect(database):
    return psycopg.connect(host="127.0.0.1", port=int(PG_PORT), user="dlp_test", password=password, dbname=database)


timings = {}
started = time.perf_counter()
subprocess.run([str(binary / "pg_dump.exe"), *args, "-d", source, "-Fc", "-f", str(dump)], env=env, check=True)
timings["dump_seconds"] = round(time.perf_counter() - started, 2)
name = "dlp_restore_" + time.strftime("%H%M%S")
started = time.perf_counter()
subprocess.run([str(binary / "createdb.exe"), *args, name], env=env, check=True)
subprocess.run([str(binary / "pg_restore.exe"), *args, "-d", name, "--exit-on-error", str(dump)], env=env, check=True)
timings["restore_seconds"] = round(time.perf_counter() - started, 2)

with connect(source) as c:
    tables = [
        row[0]
        for row in c.execute("SELECT tablename FROM pg_tables WHERE schemaname='public' ORDER BY tablename").fetchall()
    ]
counts = {}
for database in (source, name):
    with connect(database) as c:
        counts[database] = {
            table: c.execute(
                psycopg.sql.SQL("SELECT count(*) FROM {}").format(psycopg.sql.Identifier(table))
            ).fetchone()[0]
            for table in tables
        }
assert counts[source] == counts[name], "Row counts differ after restore"

url = URL.create(
    "postgresql+psycopg", username="dlp_test", password=password, host="127.0.0.1", port=int(PG_PORT), database=name
).render_as_string(hide_password=False)
verification = os.environ | {
    "DATABASE_URL": url,
    "PYTHONPATH": str(root / "backend"),
    "DLP_AUDIT_KEY_FILE": str(output / "load-audit.key"),
    "DLP_EVIDENCE_KEY_FILE": str(output / "load-evidence.key"),
    "DLP_KEY_FILE": str(output / "load-mfa.key"),
    "REQUIRE_MFA": "false",
    "AUTO_CREATE_SCHEMA": "false",
    "DLP_MONITOR_ENABLED": "false",
    "DLP_ADMIN_PASSWORD": password,
}
code = """
import os
from sqlalchemy import select
from fastapi.testclient import TestClient
from app.database import Session, Evidence
from app.platform import audit_integrity, evidence_cipher
from app.main import app

with Session() as db:
    assert audit_integrity(db)['valid'], 'audit chain broken after restore'
    proof = db.scalar(select(Evidence))
    assert evidence_cipher().decrypt(proof.encrypted) == b'Synthetic restore verification evidence'
with TestClient(app) as c:
    assert c.post('/api/v1/auth/login', json={'username': 'admin', 'password': os.environ['DLP_ADMIN_PASSWORD']}).status_code == 200
    assert c.get('/api/v1/events').json()['total'] == 5000
    assert c.get('/api/v1/incidents').status_code == 200
    assert c.get('/api/v1/reports/summary').json()['endpoints'] == 500
    assert c.get('/api/v1/endpoint-groups').json()[0]['endpoints'] == 500
print('PASS: restored API login, events, incidents, summary, groups, audit signatures and evidence decryption')
"""
started = time.perf_counter()
subprocess.run([sys.executable, "-c", code], cwd=root, env=verification, check=True)
timings["verification_seconds"] = round(time.perf_counter() - started, 2)
report = {
    "restored": True,
    "tables_compared": len(tables),
    "rows": sum(counts[source].values()),
    "counts": counts[source],
    "dump_bytes": dump.stat().st_size,
    "dump_sha256": hashlib.sha256(dump.read_bytes()).hexdigest(),
    "timings": timings,
    "scope": "Synthetic PostgreSQL database on one host; keys are files kept outside the dump",
}
(output / "restore-report.json").write_text(json.dumps(report, indent=2), encoding="utf-8")
print(json.dumps(report, indent=2))
