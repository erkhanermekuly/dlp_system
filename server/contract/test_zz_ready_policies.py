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
from test_system import audited
from app.database import now

CLIPBOARD = ["clipboard_iin_block", "clipboard_id_document_block", "clipboard_phone_block", "clipboard_iban_block", "clipboard_card_block"]

KEYS = ["removable_iin_block", "removable_iban_block", "removable_card_block", "removable_credentials_block", "removable_eds_key_block",
        "removable_id_document_block", "removable_confidential_block",
        # Medical data and medical insurance; photos and scans that could not be read (owner, 25.11.2026).
        "removable_medical_block", "removable_encrypted_block", "removable_unread_picture_block", "removable_student_records_alert",
        "removable_write_audit",
        "web_iin_block", "web_iban_block", "web_card_block", "web_credentials_block", "web_eds_key_block", "web_id_document_block",
        "web_confidential_block", "web_medical_block", "web_encrypted_block", "web_unread_picture_block", "web_upload_audit",
        # Forbidden content everywhere, memos and invoices only inside the university (owner, 24.11.2026).
        "removable_adult_block", "web_adult_block", "removable_gambling_block", "web_gambling_block", "removable_ads_block", "web_ads_block",
        "removable_memo_block", "web_memo_block", "removable_invoice_block", "web_invoice_block",
        # Matching downloads are moved into quarantine once saved.
        "download_iin_block", "download_iban_block", "download_card_block", "download_id_document_block", "download_confidential_block",
        # Screenshots with personal data, cards and accounts, and the screenshot programs that send to the internet (owner, 24.11.2026).
        "screen_iin_block", "screen_id_document_block", "screen_card_block", "screen_iban_block", "screen_credentials_block",
        "screen_medical_block", *CLIPBOARD, "app_screenshot_tools_block",
        "usb_untrusted_alert", "app_ai_audit"]
# Offered, but not part of the set an installation starts with: made only on request, and as a draft.
OPTIONAL = ["app_messengers_block", "app_unmanaged_browsers_block", "app_ai_block",
            # The rules for the mail server (EM-01 … EM-03): they act once a mail server is connected.
            "mail_iin_block", "mail_id_document_block", "mail_iban_block", "mail_card_block", "mail_credentials_block", "mail_eds_key_block",
            "mail_confidential_block", "mail_medical_block", "mail_student_records_hold", "mail_unread_picture_hold", "mail_encrypted_hold",
            "mail_adult_block", "mail_gambling_block", "mail_ads_block", "mail_memo_block", "mail_invoice_block",
            "ai_personal_data_block", "ai_student_records_block",
            "ai_phones_block", "ai_invoices_block", "ai_university_block"]


def test_the_set_is_applied_once_and_stays_the_administrators(client):
    before = {t["key"]: t for t in client.get("/api/v1/policy-templates").json()}
    assert list(before) == KEYS + OPTIONAL and all(t["state"] == "absent" and t["policy_id"] == "" for t in before.values())
    assert [key for key, t in before.items() if t["optional"]] == OPTIONAL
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
        assert all(states[key]["policy_id"] for key in KEYS)
        assert all(states[key]["state"] == "absent" and states[key]["policy_id"] == "" for key in OPTIONAL)  # «the rest» is the set, not more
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

        clipboard_ids = {states[key]["policy_id"] for key in CLIPBOARD}
        assert clipboard_ids <= set(mine)
        clipboard = [mine[policy_id] for policy_id in clipboard_ids]
        assert {p["value"] for p in clipboard} == {"kz_iin", "kz_id_document", "kz_phone", "iban_kz", "payment_card"}
        assert all(p["channel"] == "clipboard" and p["mode"] == "block" for p in clipboard)
        elsewhere, elsewhere_headers, _ = make_agent(client, department="Отдел " + uuid4().hex[:6])
        delivered_elsewhere = client.get("/api/v1/agents/policy", headers=elsewhere_headers).json()["policies"]
        assert clipboard_ids <= {p["id"] for p in delivered_elsewhere}

        ibans = states["clipboard_iban_block"]["policy_id"]
        receipt = {p["id"]: {"version": p["version"], "status": "clipboard"} for p in clipboard}
        heartbeat = client.post("/api/v1/agents/heartbeat", headers=headers, json={
            "agent_version": "0.9.12", "capabilities": ["clipboard.copy"], "policy_state": receipt,
        })
        assert heartbeat.status_code == 200, heartbeat.text
        assert "clipboard.copy" in client.get("/api/v1/endpoints/" + identity["endpoint_id"]).json()["capabilities"]

        def reported(status):
            secret = "clipboard-fixture-never-stored"
            details = {"inspection_status": "inspected", "enforcement_mechanism": "agent.clipboard",
                       "enforcement_status": status, "text": secret, "clipboard_text": secret,
                       "classifications": [{"id": "iban_kz", "count": 1, "value": secret}]}
            return {"event_id": str(uuid4()), "event_type": "clipboard.copy", "occurred_at": now(), "details": details}

        cleared, failed = reported("blocked"), reported("failed")
        response = client.post("/api/v1/agents/events:batch", headers=headers, json={"events": [cleared, failed]})
        assert response.status_code == 200, response.text
        row = stored(client, identity, cleared["event_id"])
        assert row["outcome"] == "blocked" and ibans in {m["id"] for m in row["matches"]}, row
        assert "clipboard-fixture-never-stored" not in str(row), row
        assert stored(client, identity, failed["event_id"])["outcome"] == "failed"
        assert cleared["event_id"] in {x["id"] for x in client.get("/api/v1/events?channel=clipboard").json()["items"]}

        unsupported = reported("blocked")
        assert client.post("/api/v1/agents/events:batch", headers=elsewhere_headers, json={"events": [unsupported]}).status_code == 200
        assert stored(client, elsewhere, unsupported["event_id"])["outcome"] != "blocked"

        # What the administrator switched off stays off: the set is not applied over their decision.
        assert client.post("/api/v1/policies/" + iin + "/status", json={"status": "paused"}).status_code == 200
        r = client.post("/api/v1/policy-templates/apply")
        states = {t["key"]: t for t in r.json()["templates"]}
        assert r.json()["published"] == [] and states["removable_iin_block"]["state"] == "paused"
    finally:
        for policy_id in made:
            client.post("/api/v1/policies/" + policy_id + "/status", json={"status": "paused"})


def test_the_ban_on_desktop_messengers_is_added_as_a_draft_on_request(client):
    """MS-03: the ready-made policy closes desktop messengers. Where it applies the programs stop working, so it is
    never switched on by itself: the administrator asks for it, names the departments and publishes it."""
    offered = next(t for t in client.get("/api/v1/policy-templates").json() if t["key"] == "app_messengers_block")
    assert offered["optional"] is True and offered["state"] == "absent"
    config = offered["policy"]
    assert (config["channel"], config["condition"], config["value"], config["mode"], config["severity"], config["create_incident"]) == (
        "app", "application", "telegram,whatsapp,viber,signal", "block", "high", True)

    r = client.post("/api/v1/policy-templates/apply", json={"keys": ["app_messengers_block"]})
    assert r.status_code == 200, r.text
    made = next(t for t in r.json()["templates"] if t["key"] == "app_messengers_block")
    assert r.json()["published"] == [] and made["state"] == "draft" and made["policy_id"]
    policy = next(p for p in client.get("/api/v1/policies").json() if p["id"] == made["policy_id"])
    assert policy["status"] == "draft" and policy["published_version"] is None and policy["name"] == "Запрет настольных мессенджеров"
    department = "Приёмная комиссия " + uuid4().hex[:6]
    _, inside, _ = make_agent(client, department)
    _, outside, _ = make_agent(client, "Кафедра " + uuid4().hex[:6])
    delivered = lambda headers: made["policy_id"] in [p["id"] for p in client.get("/api/v1/agents/policy", headers=headers).json()["policies"]]  # noqa: E731
    assert not delivered(inside) and not delivered(outside)  # a draft is in force nowhere
    assert client.post("/api/v1/policy-templates/apply", json={"keys": ["app_messengers_block"]}).json()["published"] == []  # and is not made twice
    assert len([p for p in client.get("/api/v1/policies").json() if p["name"] == "Запрет настольных мессенджеров"]) == 1

    # The administrator names the department, confirms the version and publishes it.
    fields = ("name", "description", "channel", "category", "condition", "value", "severity", "mode", "create_incident", "notify_user")
    edited = client.put("/api/v1/policies/" + policy["id"] + "?expected_version=1", json={k: policy[k] for k in fields} | {"department": department})
    assert edited.status_code == 200, edited.text
    try:
        assert client.post("/api/v1/policies/" + policy["id"] + "/status", json={"status": "active"}).status_code == 422  # a blocking rule is confirmed first
        assert client.post("/api/v1/policies/" + policy["id"] + "/review", json={"version": 2, "comment": "Условие и область действия проверены"}).status_code in (200, 201)
        assert client.post("/api/v1/policies/" + policy["id"] + "/status", json={"status": "active"}).status_code == 200
        assert delivered(inside) and not delivered(outside)
        assert next(t for t in client.get("/api/v1/policy-templates").json() if t["key"] == "app_messengers_block")["state"] == "active"
    finally:
        client.post("/api/v1/policies/" + policy["id"] + "/status", json={"status": "paused"})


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
            templates = {t["key"]: t["state"] for t in c.get("/api/v1/policy-templates").json()}
            assert {templates[key] for key in KEYS} == {"active"}
            assert {templates[key] for key in OPTIONAL} == {"absent"}  # the ban on messengers would close them everywhere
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
