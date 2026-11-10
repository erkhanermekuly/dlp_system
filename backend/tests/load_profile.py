"""Reproducible synthetic load against an isolated PostgreSQL database and a loopback API.

Profile: 500 registered agents, 32 concurrent connections, one heartbeat and one batch of 10 events per
agent (5000 events, every one matching an Alert policy), then the console queries an analyst would open.
Requires the project's test cluster on 127.0.0.1 (role dlp_test, password from data/local-admin.txt).

    python backend/tests/load_profile.py            # report in data/load-report.json
    DLP_LOAD_OUTPUT=<dir> DLP_TEST_PG_PORT=<port> python backend/tests/load_profile.py
"""

import asyncio
import hashlib
import json
import os
import secrets
import statistics
import subprocess
import sys
import time
from pathlib import Path
from uuid import uuid4

import httpx
import psycopg
from sqlalchemy.engine import URL

root = Path(__file__).resolve().parents[2]
output = Path(os.getenv("DLP_LOAD_OUTPUT", root / "data"))
output.mkdir(parents=True, exist_ok=True)
password = (root / "data/local-admin.txt").read_text().strip()
PG_PORT = int(os.getenv("DLP_TEST_PG_PORT", "55432"))
database = "dlp_loadtest_" + time.strftime("%H%M%S")
PORT = 8002
AGENTS, CONCURRENCY, BATCH = 500, 32, 10

with psycopg.connect(
    host="127.0.0.1", port=PG_PORT, user="dlp_test", password=password, dbname="postgres", autocommit=True
) as c:
    c.execute(psycopg.sql.SQL("CREATE DATABASE {}").format(psycopg.sql.Identifier(database)))
url = URL.create(
    "postgresql+psycopg", username="dlp_test", password=password, host="127.0.0.1", port=PG_PORT, database=database
).render_as_string(hide_password=False)
os.environ.update(
    {
        "DATABASE_URL": url,
        "PYTHONPATH": str(root / "backend"),
        "DLP_ADMIN_PASSWORD": password,
        "REQUIRE_MFA": "false",
        "AUTO_CREATE_SCHEMA": "false",
        "DLP_MONITOR_ENABLED": "false",
        "DLP_KEY_FILE": str(output / "load-mfa.key"),
        "DLP_AUDIT_KEY_FILE": str(output / "load-audit.key"),
        "DLP_EVIDENCE_KEY_FILE": str(output / "load-evidence.key"),
    }
)
sys.path.insert(0, str(root / "backend"))
# The schema comes from the migrations alone, exactly as in a deployment.
subprocess.run([sys.executable, "-m", "app.migrate"], cwd=root, env=os.environ, check=True)

from app.database import Session, Endpoint, Policy, PolicyVersion, Publication, now  # noqa: E402
from app.main import APP_VERSION, digest  # noqa: E402
from app.registry import AGENT_TARGET_DEFAULT, replace_assignments, set_groups  # noqa: E402

identities = []
with Session() as db:
    for n in range(AGENTS):
        token = secrets.token_urlsafe(48)
        e = Endpoint(
            hostname="LOAD-SYNTHETIC-" + str(n),
            token_hash=digest(token),
            department="Synthetic load",
            agent_version=AGENT_TARGET_DEFAULT,
        )
        db.add(e)
        db.flush()
        set_groups(db, e, ["Synthetic"])
        identities.append((e.id, token))
    config = {
        "name": "Synthetic load profile " + str(uuid4()),
        "channel": "file",
        "condition": "any",
        "value": "",
        "mode": "alert",
        "severity": "medium",
        "create_incident": True,
        "department": "Synthetic load",
        "exceptions": [],
    }
    p = Policy(name=config["name"], config=config, status="active")
    db.add(p)
    db.flush()
    db.add(PolicyVersion(policy_id=p.id, version=1, config=config, author="load-fixture"))
    db.add(Publication(policy_id=p.id, version=1, config=config, author="load-fixture"))
    replace_assignments(db, p.id, 1, config)
    db.commit()


def percentile(samples, p):
    return sorted(samples)[min(len(samples) - 1, int(len(samples) * p))]


def summary(samples, started):
    return {
        "requests": len(samples),
        "duration_seconds": round(time.perf_counter() - started, 3),
        "p50_ms": round(statistics.median(samples) * 1000, 2),
        "p95_ms": round(percentile(samples, 0.95) * 1000, 2),
        "max_ms": round(max(samples) * 1000, 2),
        "failures": 0,
    }


async def benchmark():
    limits = httpx.Limits(max_connections=CONCURRENCY, max_keepalive_connections=CONCURRENCY)
    async with httpx.AsyncClient(base_url=f"http://127.0.0.1:{PORT}", timeout=60, limits=limits) as c:
        sem = asyncio.Semaphore(CONCURRENCY)

        async def run(token, kind):
            async with sem:
                header = {"Authorization": "Bearer " + token}
                if kind == "heartbeat":
                    path = "/api/v1/agents/heartbeat"
                    payload = {"username": "synthetic", "agent_version": AGENT_TARGET_DEFAULT}
                else:
                    path = "/api/v1/agents/events:batch"
                    payload = {
                        "events": [
                            {
                                "event_id": str(uuid4()),
                                "event_type": "file.synthetic",
                                "occurred_at": now(),
                                "details": {"filename": "synthetic.txt", "synthetic": True},
                            }
                            for _ in range(BATCH)
                        ]
                    }
                start = time.perf_counter()
                r = await c.post(path, headers=header, json=payload)
                elapsed = time.perf_counter() - start
                if r.status_code != 200:
                    raise AssertionError(f"{kind} returned {r.status_code}: {r.text[:200]}")
                return elapsed

        report = {
            "profile": {
                "server_version": APP_VERSION,
                "agents": AGENTS,
                "concurrency": CONCURRENCY,
                "events_per_batch": BATCH,
                "database": "PostgreSQL 17.11 loopback",
                "database_name": database,
                "schema": "Alembic migrations",
                "synthetic": True,
            },
            "results": {},
        }
        for kind in ("heartbeat", "events"):
            start = time.perf_counter()
            samples = await asyncio.gather(*(run(token, kind) for _, token in identities))
            report["results"][kind] = summary(samples, start)
        report["event_intake_p95_under_2s"] = report["results"]["events"]["p95_ms"] < 2000

        # What an analyst opens right after: timed one by one with the 5000 events in place.
        login = await c.post("/api/v1/auth/login", json={"username": "admin", "password": password})
        assert login.status_code == 200, login.text
        console = {}
        for name, path in {
            "dashboard_summary": "/api/v1/reports/summary?days=7",
            "operational_report": "/api/v1/reports/operational?days=7",
            "endpoint_registry": "/api/v1/endpoints",
            "event_search": "/api/v1/events?limit=100",
            "incident_list": "/api/v1/incidents",
        }.items():
            start = time.perf_counter()
            r = await c.get(path)
            assert r.status_code == 200, f"{name}: {r.status_code} {r.text[:200]}"
            console[name + "_ms"] = round((time.perf_counter() - start) * 1000, 1)
        report["results"]["console_queries"] = console
        (output / "load-report.json").write_text(json.dumps(report, indent=2), encoding="utf-8")
        print(json.dumps(report, indent=2))

        # Fixture for the backup/restore check: one encrypted evidence file and a signed audit record.
        from app.database import Incident, Evidence
        from app.platform import evidence_cipher, signed_audit
        from sqlalchemy import select

        with Session() as db:
            incident = db.scalar(select(Incident).limit(1))
            content = b"Synthetic restore verification evidence"
            db.add(
                Evidence(
                    incident_id=incident.id,
                    filename="restore-test.txt",
                    sha256=hashlib.sha256(content).hexdigest(),
                    size=len(content),
                    encrypted=evidence_cipher().encrypt(content),
                    author="load-fixture",
                    legal_hold=True,
                )
            )
            signed_audit(db, "load-fixture", "test.evidence_created")
            db.commit()


with (output / "load-api.log").open("w", encoding="utf-8") as log:
    process = subprocess.Popen(
        [sys.executable, "-m", "uvicorn", "app.main:app", "--host", "127.0.0.1", "--port", str(PORT)],
        cwd=root,
        env=os.environ,
        stdout=log,
        stderr=log,
        creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
    )
    try:
        for _ in range(100):
            try:
                if httpx.get(f"http://127.0.0.1:{PORT}/api/v1/health").status_code == 200:
                    break
            except httpx.ConnectError:
                time.sleep(0.2)
        else:
            raise RuntimeError("Isolated load API did not start")
        asyncio.run(benchmark())
    finally:
        process.terminate()
        process.wait(timeout=10)
