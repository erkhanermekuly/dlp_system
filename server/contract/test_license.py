"""ТЗ 2.1, LC-05: a licence signed by the vendor is activated offline; past its number of agents or its term new computers
are not registered, the registered ones go on; a build may require a licence (DLP_LICENSE_REQUIRED)."""

import base64
import json
import subprocess
import sys
from datetime import date, timedelta
from pathlib import Path
from uuid import uuid4

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from sqlalchemy import select

from app.database import OperationalAlert, Session
from test_operations import run_monitor
from test_system import audited, client  # noqa: F401

ROOT = Path(__file__).resolve().parents[2]


def keypair():
    key = ec.generate_private_key(ec.SECP256R1())
    public = key.public_key().public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo).decode()
    return key, public


def signed(key, **fields):
    license = {"id": str(uuid4()), "licensee": "КазУТБ — проверка", "max_agents": 1, "issued_at": date.today().isoformat(),
               "expires_at": (date.today() + timedelta(days=365)).isoformat()} | fields
    encoded = json.dumps(license, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()
    return json.dumps({"license": license, "signature": base64.b64encode(key.sign(encoded, ec.ECDSA(hashes.SHA256()))).decode()}, ensure_ascii=False)


def enroll(client):
    token = client.post("/api/v1/enrollment-tokens", json={"department": "LC05"}).json()["token"]
    return client.post("/api/v1/agents/enroll", json={"token": token, "hostname": "LC05-" + uuid4().hex[:6]})


def test_licence_limits_new_computers_and_never_the_registered_ones(client, monkeypatch):
    key, public = keypair()
    assert client.get("/api/v1/license").json()["key_configured"] is False
    assert client.put("/api/v1/license", json={"license": signed(key)}).status_code == 409  # no key to check with
    monkeypatch.setenv("DLP_LICENSE_PUBLIC_KEY", public)
    other, _ = keypair()
    assert client.put("/api/v1/license", json={"license": signed(other)}).status_code == 422  # signed by another key
    tampered = json.loads(signed(key))
    tampered["license"]["max_agents"] = 100000
    assert client.put("/api/v1/license", json={"license": json.dumps(tampered)}).status_code == 422

    agents = client.get("/api/v1/license").json()["agents"]
    r = client.put("/api/v1/license", json={"license": signed(key, max_agents=agents + 1)})
    assert r.status_code == 200, r.text
    state = r.json()
    assert state["installed"] is True and state["max_agents"] == agents + 1 and state["full"] is False
    assert audited("license.installed", state["id"]) == 1
    assert enroll(client).status_code == 201
    refused = enroll(client)
    assert refused.status_code == 403 and "Лицензия" in refused.json()["detail"], refused.text
    run_monitor()
    with Session() as db:
        assert db.scalars(select(OperationalAlert).where(OperationalAlert.key == "license:full")).one().status == "open"

    # An expired licence: no new computers; the alert says so.
    expired = signed(key, max_agents=100000, issued_at="2024-01-01", expires_at=(date.today() - timedelta(days=2)).isoformat())
    assert client.put("/api/v1/license", json={"license": expired}).status_code == 200
    assert enroll(client).status_code == 403
    run_monitor()
    with Session() as db:
        assert db.scalars(select(OperationalAlert).where(OperationalAlert.key == "license:expired")).one().status == "open"

    # A licence that ends within 30 days still registers computers, with a warning.
    soon = signed(key, max_agents=100000, expires_at=(date.today() + timedelta(days=10)).isoformat())
    assert client.put("/api/v1/license", json={"license": soon}).status_code == 200
    assert enroll(client).status_code == 201
    run_monitor()
    with Session() as db:
        assert db.scalars(select(OperationalAlert).where(OperationalAlert.key == "license:expiring")).one().status == "open"
        assert db.scalars(select(OperationalAlert).where(OperationalAlert.key == "license:expired")).one().status == "resolved"
    with Session() as db:
        from sqlalchemy import text

        db.execute(text("DELETE FROM settings WHERE key='license'"))
        db.commit()
    run_monitor()


def test_a_build_that_requires_a_licence_registers_nothing_without_one(client, monkeypatch):
    with Session() as db:
        from sqlalchemy import text

        db.execute(text("DELETE FROM settings WHERE key='license'"))
        db.commit()
    assert enroll(client).status_code == 201  # the university's own installation: no licence, no limit
    monkeypatch.setenv("DLP_LICENSE_REQUIRED", "true")
    assert client.get("/api/v1/license").json()["required"] is True
    refused = enroll(client)
    assert refused.status_code == 403 and "Лицензия не установлена" in refused.json()["detail"], refused.text


def test_the_signing_tool_makes_a_licence_the_server_accepts(client, monkeypatch, tmp_path):
    key_file = tmp_path / "license-key.pem"
    tool = str(ROOT / "deployment" / "sign-license.py")
    subprocess.run([sys.executable, tool, "--key", str(key_file), "--generate-key"], check=True, capture_output=True)
    out = tmp_path / "license.json"
    subprocess.run([sys.executable, tool, "--key", str(key_file), "--licensee", "Организация «Тест»", "--max-agents", "100000",
                    "--expires", (date.today() + timedelta(days=400)).isoformat(), "--output", str(out)], check=True, capture_output=True)
    monkeypatch.setenv("DLP_LICENSE_PUBLIC_KEY", (tmp_path / "license-key.public.pem").read_text())
    r = client.put("/api/v1/license", json={"license": out.read_text(encoding="utf-8")})
    assert r.status_code == 200 and r.json()["licensee"] == "Организация «Тест»", r.text
    with Session() as db:
        from sqlalchemy import text

        db.execute(text("DELETE FROM settings WHERE key='license'"))
        db.commit()
