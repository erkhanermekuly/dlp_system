"""Ready-made policies: an installation protects without anyone composing rules first.

The file runs last (zz): the set applies to every device, so it is paused again before other scenarios could meet it.
"""

import os
import socket
import ssl
import subprocess
import tempfile
import time
from pathlib import Path
from uuid import uuid4

import httpx

import harness
from test_removable_block import inspected, stored
from test_system import client, make_agent  # noqa: F401
from test_watch import audited

KEYS = ["removable_iin_block", "removable_iban_block", "removable_card_block", "removable_credentials_block", "removable_eds_key_block",
        "removable_id_document_block", "removable_confidential_block", "removable_student_records_alert", "removable_write_audit",
        "web_iin_block", "web_iban_block", "web_card_block", "web_credentials_block", "web_eds_key_block", "web_id_document_block",
        "web_confidential_block", "web_upload_audit",
        "usb_untrusted_alert"]


def test_the_set_is_applied_once_and_stays_the_administrators(client):
    before = {t["key"]: t for t in client.get("/api/v1/policy-templates").json()}
    assert list(before) == KEYS and all(t["state"] == "absent" and t["policy_id"] == "" for t in before.values())
    assert before["removable_iin_block"]["policy"]["mode"] == "block" and before["removable_iin_block"]["policy"]["location"] == "removable"
    made = []
    try:
        r = client.post("/api/v1/policy-templates/apply", json={"keys": ["removable_iin_block"]})
        assert r.status_code == 200, r.text
        assert r.json()["published"] == ["ИИН на съёмном носителе: блокировка"]
        states = {t["key"]: t for t in r.json()["templates"]}
        assert states["removable_iin_block"]["state"] == "active" and states["removable_iban_block"]["state"] == "absent"
        made.append(states["removable_iin_block"]["policy_id"])

        r = client.post("/api/v1/policy-templates/apply")  # the rest
        assert r.status_code == 200, r.text
        states = {t["key"]: t for t in r.json()["templates"]}
        assert "ИИН на съёмном носителе: блокировка" not in r.json()["published"] and len(r.json()["published"]) >= 1
        assert all(t["policy_id"] for t in states.values())
        made += [t["policy_id"] for t in states.values() if t["state"] == "active" and t["policy_id"] not in made]
        assert client.post("/api/v1/policy-templates/apply").json()["published"] == []  # nothing is made twice

        # The policy is an ordinary one: confirmed, published, listed, and in force on a device of any department.
        iin = states["removable_iin_block"]["policy_id"]
        listed = next(p for p in client.get("/api/v1/policies").json() if p["id"] == iin)
        assert listed["status"] == "active" and listed["published_version"] == 1 and listed["inspect_content"] is True
        assert audited("policy.reviewed", iin) == 1 and audited("policy.active", iin) == 1 and audited("policy.templates_applied", "") >= 2
        identity, headers, _ = make_agent(client, department="Кафедра " + uuid4().hex[:6])
        mine = {p["id"]: p for p in client.get("/api/v1/agents/policy", headers=headers).json()["policies"]}
        assert mine[iin]["mode"] == "block" and mine[iin]["location"] == "removable"
        closed = next(p for p in mine.values() if p["channel"] == "usb" and p["mode"] == "block")
        assert closed["condition"] == "untrusted" and isinstance(closed["trusted_media"], list)  # media are closed; the list says which are open here
        taken = inspected("STICK-" + uuid4().hex[:8], "quarantined", [{"id": "kz_iin", "count": 1}], quarantine_id=uuid4().hex, sha256="0" * 64)
        assert client.post("/api/v1/agents/events:batch", headers=headers, json={"events": [taken]}).status_code == 200
        row = stored(client, identity, taken["event_id"])
        assert row["outcome"] == "blocked" and iin in [m["id"] for m in row["matches"]], row

        # What the administrator switched off stays off: the set is not applied over their decision.
        assert client.post("/api/v1/policies/" + iin + "/status", json={"status": "paused"}).status_code == 200
        r = client.post("/api/v1/policy-templates/apply")
        states = {t["key"]: t for t in r.json()["templates"]}
        assert r.json()["published"] == [] and states["removable_iin_block"]["state"] == "paused"
    finally:
        for policy_id in made:
            client.post("/api/v1/policies/" + policy_id + "/status", json={"status": "paused"})


def launch(folder, **settings):
    """A second server on its own empty database: what a new installation does when it starts."""
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        port = probe.getsockname()[1]
    env = dict(os.environ, DATABASE_URL="sqlite:///" + (folder / "fresh.db").as_posix(), DLP_ADMIN_PASSWORD="Fresh-Install-Password-123!",
               DLP_KEY_FILE=str(folder / "mfa.key"), DLP_AUDIT_KEY_FILE=str(folder / "audit.key"), DLP_EVIDENCE_KEY_FILE=str(folder / "evidence.key"),
               DLP_LISTEN=f"127.0.0.1:{port}", DLP_MONITOR_ENABLED="false", DLP_MFA="off")
    env.pop("DLP_TEST_HOOKS", None)
    env.pop("DLP_DEFAULT_POLICIES", None)
    env.update(settings)
    binary = os.getenv("DLP_SERVER_BINARY") or str(harness.WORK / ("dlp-server.exe" if os.name == "nt" else "dlp-server"))
    if not Path(binary).exists():
        binary = harness._build()
    assert subprocess.run([binary, "migrate"], cwd=folder, env=env, capture_output=True, timeout=120).returncode == 0
    process = subprocess.Popen([binary], cwd=folder, env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    base = f"http://127.0.0.1:{port}"
    for _ in range(300):
        try:
            if httpx.get(base + "/api/v1/health", timeout=2).status_code == 200:
                break
        except httpx.HTTPError:
            time.sleep(0.1)
    c = httpx.Client(base_url=base, timeout=30, headers={"Origin": base})
    r = c.post("/api/v1/auth/login", json={"username": "admin", "password": "Fresh-Install-Password-123!", "otp": ""})
    assert r.status_code == 200, r.text
    return process, c


def test_a_new_installation_starts_protected():
    if os.getenv("DLP_TEST_DATABASE_URL"):
        return  # the second server uses its own SQLite file; the behaviour does not depend on the dialect
    with tempfile.TemporaryDirectory(prefix="dlp-fresh-", ignore_cleanup_errors=True) as work:
        folder = Path(work)
        process, c = launch(folder)
        try:
            policies = c.get("/api/v1/policies").json()
            assert len(policies) == len(KEYS) and all(p["status"] == "active" and p["published_version"] == 1 for p in policies), policies
            assert {t["state"] for t in c.get("/api/v1/policy-templates").json()} == {"active"}
            iin = next(p for p in policies if p["name"] == "ИИН на съёмном носителе: блокировка")
            # The administrator archives one; a restart does not bring it back.
            assert c.post("/api/v1/policies/" + iin["id"] + "/status", json={"status": "archived"}).status_code == 200
        finally:
            process.terminate()
            process.wait(timeout=30)
        process, c = launch(folder)
        try:
            policies = c.get("/api/v1/policies").json()
            assert len(policies) == len(KEYS) and [p["status"] for p in policies if p["id"] == iin["id"]] == ["archived"]
        finally:
            process.terminate()
            process.wait(timeout=30)
    # Switched off, a new installation starts with no policy at all.
    with tempfile.TemporaryDirectory(prefix="dlp-fresh-", ignore_cleanup_errors=True) as work:
        process, c = launch(Path(work), DLP_DEFAULT_POLICIES="off")
        try:
            assert c.get("/api/v1/policies").json() == []
        finally:
            process.terminate()
            process.wait(timeout=30)


def test_an_encrypted_address_for_the_network_beside_the_local_one():
    """A pilot in a local network: other computers reach the server over HTTPS with the installation's own authority."""
    if os.getenv("DLP_TEST_DATABASE_URL"):
        return  # as above: the second server keeps its own SQLite file
    with tempfile.TemporaryDirectory(prefix="dlp-tls-", ignore_cleanup_errors=True) as work:
        folder = Path(work)
        binary = os.getenv("DLP_SERVER_BINARY") or str(harness.WORK / ("dlp-server.exe" if os.name == "nt" else "dlp-server"))
        if not Path(binary).exists():
            binary = harness._build()
        made = subprocess.run([binary, "tls-init", str(folder / "tls"), "localhost", "127.0.0.1"], capture_output=True, timeout=60)
        assert made.returncode == 0, made.stderr
        assert {p.name for p in (folder / "tls").iterdir()} == {"ca.pem", "ca.key", "server.pem", "server.key"}
        authority = (folder / "tls" / "ca.pem").read_bytes()
        again = subprocess.run([binary, "tls-init", str(folder / "tls"), "localhost", "127.0.0.1"], capture_output=True, timeout=60)
        assert again.returncode == 0 and (folder / "tls" / "ca.pem").read_bytes() == authority  # the authority is made once
        with socket.socket() as probe:
            probe.bind(("127.0.0.1", 0))
            secure_port = probe.getsockname()[1]
        process, local = launch(folder, DLP_TLS_CERT_FILE=str(folder / "tls" / "server.pem"), DLP_TLS_KEY_FILE=str(folder / "tls" / "server.key"),
                                DLP_TLS_LISTEN=f"127.0.0.1:{secure_port}", DLP_DEFAULT_POLICIES="off")
        try:
            assert local.get("/api/v1/auth/me").status_code == 200  # the local address works as before, in clear
            base = f"https://localhost:{secure_port}"
            trusted = httpx.Client(base_url=base, verify=ssl.create_default_context(cafile=str(folder / "tls" / "ca.pem")), timeout=30, headers={"Origin": base})
            assert trusted.get("/api/v1/health").status_code == 200
            r = trusted.post("/api/v1/auth/login", json={"username": "admin", "password": "Fresh-Install-Password-123!", "otp": ""})
            assert r.status_code == 200 and "secure" in r.headers["set-cookie"].lower(), r.headers
            assert trusted.get("/api/v1/auth/me").status_code == 200
            # Somebody who does not hold the authority of this installation does not trust the server.
            try:
                httpx.get(base + "/api/v1/health", timeout=10)
                raise AssertionError("a client without the authority trusted the server")
            except httpx.ConnectError:
                pass
            # The local cookie is not marked Secure: the console on the loopback address keeps working over HTTP.
            r = local.post("/api/v1/auth/login", json={"username": "admin", "password": "Fresh-Install-Password-123!", "otp": ""})
            assert r.status_code == 200 and "secure" not in r.headers["set-cookie"].lower()
        finally:
            process.terminate()
            process.wait(timeout=30)
