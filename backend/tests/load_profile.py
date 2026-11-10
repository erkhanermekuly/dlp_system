"""Run a reproducible synthetic load against an isolated PostgreSQL DB and loopback API."""

import asyncio, hashlib, json, os, secrets, statistics, subprocess, time
from pathlib import Path
from uuid import uuid4
import httpx
import psycopg
from sqlalchemy.engine import URL

root = Path(__file__).resolve().parents[2]
password = (root / "data/local-admin.txt").read_text().strip()
database = "dlp_loadtest_" + time.strftime("%H%M%S")
with psycopg.connect(
    host="127.0.0.1", port=55432, user="dlp_test", password=password, dbname="postgres", autocommit=True
) as c:
    c.execute(psycopg.sql.SQL("CREATE DATABASE {}").format(psycopg.sql.Identifier(database)))
url = URL.create(
    "postgresql+psycopg", username="dlp_test", password=password, host="127.0.0.1", port=55432, database=database
).render_as_string(hide_password=False)
os.environ.update(
    {
        "DATABASE_URL": url,
        "PYTHONPATH": "backend",
        "DLP_ADMIN_PASSWORD": password,
        "REQUIRE_MFA": "false",
        "DLP_KEY_FILE": str(root / "data/load-mfa.key"),
        "DLP_AUDIT_KEY_FILE": str(root / "data/load-audit.key"),
        "DLP_EVIDENCE_KEY_FILE": str(root / "data/load-evidence.key"),
    }
)
from app.database import Base, engine, Session, Endpoint, Policy, PolicyVersion, Publication, now
from app.main import digest

Base.metadata.create_all(engine)
identities = []
with Session() as db:
    for n in range(500):
        token = secrets.token_urlsafe(48)
        e = Endpoint(
            hostname="LOAD-SYNTHETIC-" + str(n),
            token_hash=digest(token),
            department="Synthetic load",
            agent_version="0.2.0",
        )
        db.add(e)
        db.flush()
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
    db.commit()


def percentile(samples, p):
    return sorted(samples)[min(len(samples) - 1, int(len(samples) * p))]


async def benchmark():
    limits = httpx.Limits(max_connections=32, max_keepalive_connections=32)
    async with httpx.AsyncClient(base_url="http://127.0.0.1:8002", timeout=60, limits=limits) as c:
        sem = asyncio.Semaphore(32)

        async def run(eid, token, kind):
            async with sem:
                header = {"Authorization": "Bearer " + token}
                if kind == "heartbeat":
                    path = "/api/v1/agents/heartbeat"
                    payload = {"username": "synthetic", "agent_version": "0.2.0"}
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
                            for _ in range(10)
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
                "agents": 500,
                "concurrency": 32,
                "events_per_batch": 10,
                "database": "PostgreSQL 17.11 loopback",
                "database_name": database,
                "synthetic": True,
            },
            "results": {},
        }
        for kind in ("heartbeat", "events"):
            start = time.perf_counter()
            samples = await asyncio.gather(*(run(eid, token, kind) for eid, token in identities))
            report["results"][kind] = {
                "requests": len(samples),
                "duration_seconds": round(time.perf_counter() - start, 3),
                "p50_ms": round(statistics.median(samples) * 1000, 2),
                "p95_ms": round(percentile(samples, 0.95) * 1000, 2),
                "max_ms": round(max(samples) * 1000, 2),
                "failures": 0,
            }
        report["event_intake_p95_under_2s"] = report["results"]["events"]["p95_ms"] < 2000
        (root / "data/load-report.json").write_text(json.dumps(report, indent=2), encoding="utf-8")
        print(json.dumps(report, indent=2))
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


with (root / "data/load-api.log").open("w", encoding="utf-8") as log:
    process = subprocess.Popen(
        [
            str(root / ".venv/Scripts/python.exe"),
            "-m",
            "uvicorn",
            "app.main:app",
            "--host",
            "127.0.0.1",
            "--port",
            "8002",
        ],
        env=os.environ,
        stdout=log,
        stderr=log,
        creationflags=subprocess.CREATE_NO_WINDOW,
    )
    try:
        for _ in range(50):
            try:
                if httpx.get("http://127.0.0.1:8002/api/v1/health").status_code == 200:
                    break
            except httpx.ConnectError:
                time.sleep(0.2)
        else:
            raise RuntimeError("Isolated load API did not start")
        asyncio.run(benchmark())
    finally:
        process.terminate()
        process.wait(timeout=10)
