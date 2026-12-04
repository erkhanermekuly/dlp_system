import base64
import hashlib
import json
from datetime import datetime, timezone, timedelta
from uuid import uuid4

from test_system import client, make_agent, make_policy
from app.database import Session, Audit, Evidence, Event, Incident, TrustedDevice, User, Endpoint, now, write_session
from app.classification import valid_iin, valid_iban, classify
from app.platform import canonical
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from sqlalchemy import select


def future():
    return (datetime.now(timezone.utc) + timedelta(days=1)).isoformat()


def event(details, channel="usb"):
    return {"event_id": str(uuid4()), "event_type": channel + ".observed", "occurred_at": now(), "details": details}


def user(c, role="admin"):
    name = "test-" + str(uuid4())[:8]
    password = "Enterprise-Test-Password-123!"
    r = c.post("/api/v1/users", json={"username": name, "name": "Test User", "password": password, "role": role})
    assert r.status_code == 201, r.text
    return name, password, r.json()["id"]


def login(c, name, password, otp=""):
    r = c.post("/api/v1/auth/login", json={"username": name, "password": password, "otp": otp})
    assert r.status_code == 200, r.text


def incident(c):
    i, h, _ = make_agent(c)
    p = make_policy(c, condition="any", value=str(uuid4()))
    assert c.post("/api/v1/policies/" + p["id"] + "/status", json={"status": "active"}).status_code == 200
    e = event({"serial": "EVIDENCE-" + str(uuid4())})
    assert c.post("/api/v1/agents/events:batch", headers=h, json={"events": [e]}).status_code == 200
    return next(x for x in c.get("/api/v1/incidents").json() if x["policy_id"] == p["id"])


def test_published_policy_survives_draft_edit(client):
    i, h, _ = make_agent(client)
    p = make_policy(client, value=str(uuid4()))
    client.post("/api/v1/policies/" + p["id"] + "/status", json={"status": "active"})
    updated = client.put(
        "/api/v1/policies/" + p["id"] + "?expected_version=1",
        json=p | {"name": "Updated draft", "severity": "critical"},
    )
    assert updated.status_code == 200
    assigned = next(x for x in client.get("/api/v1/agents/policy", headers=h).json()["policies"] if x["id"] == p["id"])
    assert assigned["version"] == 1 and assigned["severity"] == "high"
    listed = next(x for x in client.get("/api/v1/policies").json() if x["id"] == p["id"])
    assert listed["version"] == 2 and listed["published_version"] == 1
    client.post("/api/v1/policies/" + p["id"] + "/status", json={"status": "paused"})
    assert p["id"] not in [x["id"] for x in client.get("/api/v1/agents/policy", headers=h).json()["policies"]]


def test_usb_trust_is_server_authoritative(client):
    i, h, _ = make_agent(client)
    serial = "SERIAL-" + str(uuid4())
    p = make_policy(client, value=str(uuid4()))
    client.post("/api/v1/policies/" + p["id"] + "/status", json={"status": "active"})
    e = event({"serial": serial, "trusted": True})
    client.post("/api/v1/agents/events:batch", headers=h, json={"events": [e]})
    row = next(
        x
        for x in client.get("/api/v1/events?endpoint_id=" + i["endpoint_id"]).json()["items"]
        if x["id"] == e["event_id"]
    )
    assert row["details"]["trusted"] is False
    r = client.post(
        "/api/v1/trusted-devices",
        json={
            "serial": serial,
            "name": "Test USB",
            "reason": "Approved synthetic fixture",
            "expires_at": future(),
            "department": "Бухгалтерия",
        },
    )
    assert r.status_code == 201, r.text
    e = event({"serial": serial, "trusted": False})
    client.post("/api/v1/agents/events:batch", headers=h, json={"events": [e]})
    row = next(
        x
        for x in client.get("/api/v1/events?endpoint_id=" + i["endpoint_id"]).json()["items"]
        if x["id"] == e["event_id"]
    )
    assert row["details"]["trusted"] is True
    assert not any(x["id"] == p["id"] for x in row["matches"])


def test_unknown_usb_does_not_claim_untrusted(client):
    i, h, _ = make_agent(client)
    e = event({"trusted": False})
    client.post("/api/v1/agents/events:batch", headers=h, json={"events": [e]})
    row = next(
        x
        for x in client.get("/api/v1/events?endpoint_id=" + i["endpoint_id"]).json()["items"]
        if x["id"] == e["event_id"]
    )
    assert "trusted" not in row["details"]


def test_approval_decided_by_any_administrator_once(client):
    """One role, duties not separated: the administrator who asked may also decide; a decision is taken once."""
    r = client.post(
        "/api/v1/approvals",
        json={"serial": "APPROVAL-" + str(uuid4()), "reason": "Temporary research transfer", "expires_at": future()},
    )
    assert r.status_code == 201
    aid = r.json()["id"]
    assert (
        client.post(
            "/api/v1/approvals/" + aid + "/decision",
            json={"decision": "approved", "comment": "Approved for this fixture"},
        ).status_code
        == 200
    )
    assert (
        client.post(
            "/api/v1/approvals/" + aid + "/decision", json={"decision": "approved", "comment": "Second decision"}
        ).status_code
        == 409
    )


def test_notifications_per_user_read(client):
    i = incident(client)
    n = next(n for n in client.get("/api/v1/notifications").json() if n["incident_id"] == i["id"])
    assert n["read"] is False
    assert client.post("/api/v1/notifications/" + n["id"] + "/read").status_code == 200
    assert next(x for x in client.get("/api/v1/notifications").json() if x["id"] == n["id"])["read"] is True


def test_evidence_encryption_download_hold_and_rbac(client):
    i = incident(client)
    blob = b"SYNTHETIC EVIDENCE; no actual personal information"
    r = client.post("/api/v1/incidents/" + i["id"] + "/evidence", files={"file": ("../../test.txt", blob)})
    assert r.status_code == 201, r.text
    eid = r.json()["id"]
    assert r.json()["filename"] == "test.txt"
    with Session() as db:
        stored = db.get(Evidence, eid)
        assert stored.encrypted != blob and blob not in stored.encrypted
    # AC-04: evidence opens only with a reason, which the audit log keeps.
    assert client.get("/api/v1/evidence/" + eid + "/download").status_code == 422
    downloaded = client.get("/api/v1/evidence/" + eid + "/download", params={"reason": "Проверка по инциденту " + i["number"]})
    assert downloaded.status_code == 200, downloaded.text
    with Session() as db:
        record = db.scalars(select(Audit).where(Audit.action == "evidence.downloaded", Audit.target == eid)).one()
        assert record.details["reason"] == "Проверка по инциденту " + i["number"]
    assert downloaded.content == blob and downloaded.headers["x-content-sha256"] == hashlib.sha256(blob).hexdigest()
    assert (
        client.patch(
            "/api/v1/evidence/" + eid + "/hold", json={"legal_hold": True, "reason": "Synthetic preservation test"}
        ).status_code
        == 200
    )
    client.post("/api/v1/auth/logout")
    assert client.get("/api/v1/evidence/" + eid + "/download", params={"reason": "after logout"}).status_code == 401
    assert client.get("/api/v1/incidents/" + i["id"] + "/evidence").status_code == 401


def test_audit_tampering_detected(client):
    assert client.get("/api/v1/audit-integrity").json()["valid"] is True
    with Session() as db:
        row = db.scalar(select(Audit).order_by(Audit.created_at.desc()))
        original = row.action
        target = row.id
        row.action = "tampered"
        db.commit()
    assert client.get("/api/v1/audit-integrity").json()["valid"] is False
    with Session() as db:
        db.get(Audit, target).action = original
        db.commit()
    assert client.get("/api/v1/audit-integrity").json()["valid"] is True


def test_an_unsealed_record_breaks_the_log_unless_it_is_historic(client):
    """Every record is sealed in the transaction that writes it, since release 0.5.0 and in this server: a record
    without a seal is either one of the first releases (taken into audit_legacy when the database came under this
    server) or it was put in past the server. The check fails on the second kind, and the list marks both."""
    from sqlalchemy import text

    assert client.get("/api/v1/audit-integrity").json()["valid"] is True
    forged = str(uuid4())
    with Session() as db:
        db.add(Audit(id=forged, created_at=now(), actor="admin", action="user.created", target="ghost-" + forged[:8], details={}))
        db.commit()

    def listed():
        return next(row for row in client.get("/api/v1/audit-log", params={"q": "user.created"}).json() if row["id"] == forged)

    try:
        state = client.get("/api/v1/audit-integrity").json()
        assert state["valid"] is False and state["failed_record"] == forged, state
        assert listed()["sealed"] is False and listed()["legacy"] is False
        assert all(row["sealed"] for row in client.get("/api/v1/audit-log").json() if row["id"] != forged)
        # The same record among those of the first releases is history, counted as such.
        with Session() as db:
            db.execute(text("INSERT INTO audit_legacy (audit_id) VALUES (:id)"), {"id": forged})
            db.commit()
        state = client.get("/api/v1/audit-integrity").json()
        assert state["valid"] is True and state["legacy_unsigned"] == 1, state
        assert listed()["sealed"] is False and listed()["legacy"] is True
    finally:
        with Session() as db:
            db.execute(text("DELETE FROM audit_legacy WHERE audit_id=:id"), {"id": forged})
            db.execute(text("DELETE FROM audit_log WHERE id=:id"), {"id": forged})
            db.commit()
    state = client.get("/api/v1/audit-integrity").json()
    assert state["valid"] is True and state["legacy_unsigned"] == 0, state


def test_integration_scope_and_revocation(client):
    i, h, _ = make_agent(client)
    other, _, _ = make_agent(client)
    r = client.post(
        "/api/v1/integrations",
        json={"name": "Synthetic mail gateway", "channel": "email", "endpoint_ids": [i["endpoint_id"]]},
    )
    assert r.status_code == 201, r.text
    data = r.json()
    url = "/api/v1/integrations/" + data["id"] + "/events/"
    header = {"Authorization": "Bearer " + data["token"]}
    body = {"events": [event({"domain": "example.invalid"}, "email")]}
    assert client.post(url + i["endpoint_id"], headers=header, json=body).status_code == 200
    assert client.post(url + other["endpoint_id"], headers=header, json=body).status_code == 403
    assert client.post(url + i["endpoint_id"], headers=header, json={"events": [event({}, "web")]}).status_code == 403
    client.patch("/api/v1/integrations/" + data["id"], json={"enabled": False})
    assert client.post(url + i["endpoint_id"], headers=header, json=body).status_code == 401


def test_classifiers_checksum_and_minimum(client):
    prefix = "99010130001"
    digits = list(map(int, prefix))
    check = sum(d * w for d, w in zip(digits, range(1, 12))) % 11
    if check == 10:
        check = sum(d * w for d, w in zip(digits, [3, 4, 5, 6, 7, 8, 9, 10, 11, 1, 2])) % 11
    value = prefix + str(check)
    assert check < 10 and valid_iin(value)
    assert not valid_iin(value[:-1] + str((check + 1) % 10)) and not valid_iin("000000000000")
    assert not valid_iban("KZ00000000000000000000")
    assert any(c["id"] == "kz_iin" for c in classify("ИИН " + value))
    r = client.post(
        "/api/v1/policies/test",
        json={
            "policy": {
                "name": "IIN data test",
                "channel": "file",
                "condition": "classifier",
                "value": "kz_iin",
                "inspect_content": True,
            },
            "event_type": "file.inspected",
            "details": {"text": "ИИН " + value},
        },
    )
    assert r.json()["matched"] is True
    r = client.post(
        "/api/v1/policies/test",
        json={
            "policy": {
                "name": "IIN count test",
                "channel": "file",
                "condition": "classifier",
                "value": "kz_iin",
                "inspect_content": True,
                "minimum_matches": 2,
            },
            "event_type": "file.inspected",
            "details": {"text": "ИИН " + value},
        },
    )
    assert r.json()["matched"] is False


def test_retention_hold_protects_evidence(client):
    i = incident(client)
    eid = client.post("/api/v1/incidents/" + i["id"] + "/evidence", files={"file": ("hold.txt", b"synthetic")}).json()[
        "id"
    ]
    client.patch("/api/v1/evidence/" + eid + "/hold", json={"legal_hold": True, "reason": "Preserve pending review"})
    with write_session() as db:
        db.get(Evidence, eid).created_at = "2001-01-01T00:00:00+00:00"
        db.get(Incident, i["id"]).status = "closed"
        db.commit()
    assert client.post("/api/v1/settings/retention/purge", json={"confirmation": "wrong"}).status_code == 422
    assert (
        client.post("/api/v1/settings/retention/purge", json={"confirmation": "DELETE_EXPIRED_DATA"}).status_code == 200
    )
    assert client.get("/api/v1/evidence/" + eid + "/download", params={"reason": "after retention"}).status_code == 200


def test_metrics_service_token(client, monkeypatch):
    monkeypatch.setenv("DLP_METRICS_TOKEN", "test-metrics-service-token")
    assert client.get("/api/v1/metrics/prometheus").status_code == 401
    r = client.get("/api/v1/metrics/prometheus", headers={"Authorization": "Bearer test-metrics-service-token"})
    assert r.status_code == 200 and "dlp_endpoints_total" in r.text


def test_signed_release_rejects_tampering(client, monkeypatch):
    key = ec.generate_private_key(ec.SECP256R1())
    public = (
        key.public_key()
        .public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
        .decode()
    )
    monkeypatch.setenv("DLP_RELEASE_PUBLIC_KEY", public)
    package = b"Synthetic signed binary fixture, not an executable"
    manifest = {
        "version": "9.8.7",
        "sha256": hashlib.sha256(package).hexdigest(),
        "size": len(package),
        "platform": "win-x64",
        "endpoint_ids": ["nonexistent-pilot-id"],
    }
    sig = base64.b64encode(key.sign(canonical(manifest), ec.ECDSA(hashes.SHA256()))).decode()
    fields = {"manifest": json.dumps(manifest), "signature": sig}
    bad = client.post("/api/v1/agent-releases", data=fields, files={"file": ("agent.exe", package + b"tampered")})
    assert bad.status_code == 422
    r = client.post("/api/v1/agent-releases", data=fields, files={"file": ("agent.exe", package)})
    assert r.status_code == 201, r.text
    rid = r.json()["id"]
    client.patch("/api/v1/agent-releases/" + rid, json={"enabled": True})
    _, h, _ = make_agent(client)
    assert client.get("/api/v1/agents/update/" + rid + "/package", headers=h).status_code == 404


def test_password_reset_revokes_and_gates(client):
    name, password, uid = user(client)
    assert (
        client.post(
            "/api/v1/users/" + uid + "/reset-password", json={"new_password": "Temporary-New-Password-123!"}
        ).status_code
        == 200
    )
    client.post("/api/v1/auth/logout")
    login(client, name, "Temporary-New-Password-123!")
    assert client.get("/api/v1/events").status_code == 403
    assert client.get("/api/v1/auth/security").json()["must_change_password"] is True
    assert (
        client.post(
            "/api/v1/auth/password",
            json={
                "current_password": "Temporary-New-Password-123!",
                "new_password": "Changed-Enterprise-Password-123!",
            },
        ).status_code
        == 200
    )
    assert client.get("/api/v1/auth/me").status_code == 401
    login(client, name, "Changed-Enterprise-Password-123!")
    assert client.get("/api/v1/events").status_code == 200


def test_critical_policy_requires_an_explicit_confirmation(client):
    """A critical or blocking version is published only after it was confirmed; duties are not separated, so its
    author may confirm it himself. A confirmation holds for that version only."""
    p = make_policy(client, severity="critical", condition="any", value=str(uuid4()))
    assert client.post("/api/v1/policies/" + p["id"] + "/status", json={"status": "active"}).status_code == 422
    assert client.post("/api/v1/policies/" + p["id"] + "/review", json={"version": 2, "comment": "Not this version"}).status_code == 404
    assert (
        client.post(
            "/api/v1/policies/" + p["id"] + "/review", json={"version": 1, "comment": "Author confirms the synthetic policy"}
        ).status_code
        == 200
    )
    assert client.post("/api/v1/policies/" + p["id"] + "/status", json={"status": "active"}).status_code == 200


def test_enforcement_requires_evidence_capability_and_review(client):
    i = incident(client)
    eid = client.post(
        "/api/v1/incidents/" + i["id"] + "/evidence",
        files={
            "file": (
                "synthetic-lab-protocol.txt",
                b"SYNTHETIC TEST FIXTURE: not a real physical acceptance certificate",
            )
        },
    ).json()["id"]
    with write_session() as db:
        endpoint = db.get(Endpoint, i["endpoint_id"])
        endpoint.os = "Windows TEST"
        endpoint.agent_version = "0.2.0"
        endpoint.capabilities = ["usb.policy"]
        db.commit()
    body = {
        "endpoint_id": i["endpoint_id"],
        "evidence_id": eid,
        "expires_at": future(),
        "notes": "Synthetic unit-test fixture verifies admission rules only; no real hardware tested",
        "confirmation": "PHYSICAL_WRITE_DENIED_AND_ROLLBACK_TESTED",
    }
    assert client.post("/api/v1/enforcement-tests", json=body).status_code == 201
    p = make_policy(
        client,
        mode="block",
        condition="any",
        usb_action="deny_write",
        endpoint_ids=[i["endpoint_id"]],
        value=str(uuid4()),
    )
    assert client.post("/api/v1/policies/" + p["id"] + "/status", json={"status": "active"}).status_code == 422
    assert (
        client.post(
            "/api/v1/policies/" + p["id"] + "/review",
            json={"version": 1, "comment": "Verified only synthetic admission fixture"},
        ).status_code
        == 200
    )
    assert client.post("/api/v1/policies/" + p["id"] + "/status", json={"status": "active"}).status_code == 200


def test_metadata_minimization_is_recursive(client):
    i, h, _ = make_agent(client)
    e = event(
        {"nested": {"password": "must-not-persist", "text": "raw-content", "safe": "metadata"}, "body": "mail body"},
        "file",
    )
    client.post("/api/v1/agents/events:batch", headers=h, json={"events": [e]})
    row = next(
        x
        for x in client.get("/api/v1/events?endpoint_id=" + i["endpoint_id"]).json()["items"]
        if x["id"] == e["event_id"]
    )
    assert row["details"]["nested"] == {"safe": "metadata"} and "body" not in row["details"]


def test_recovery_codes_are_one_use(client):
    import pyotp

    name, password, _ = user(client)
    client.post("/api/v1/auth/logout")
    login(client, name, password)
    secret = client.post("/api/v1/auth/mfa/setup").json()["secret"]
    assert client.post("/api/v1/auth/mfa/confirm", json={"otp": pyotp.TOTP(secret).now()}).status_code == 200
    r = client.post("/api/v1/auth/recovery-codes", json={"current_password": password})
    assert r.status_code == 200 and len(r.json()["codes"]) == 8
    code = r.json()["codes"][0]
    client.post("/api/v1/auth/logout")
    login(client, name, password, code)
    assert client.get("/api/v1/auth/security").json()["recovery_codes_remaining"] == 7
    client.post("/api/v1/auth/logout")
    assert (
        client.post("/api/v1/auth/login", json={"username": name, "password": password, "otp": code}).status_code == 401
    )


def test_audit_checkpoint_anchor(client):
    checkpoint = client.get("/api/v1/audit-integrity").json()
    assert client.post("/api/v1/audit-integrity/verify-checkpoint", json=checkpoint).json()["valid"] is True
    checkpoint["checkpoint"]["signature"] = "f" * 64
    assert client.post("/api/v1/audit-integrity/verify-checkpoint", json=checkpoint).status_code == 422


def test_enrollment_response_loss_is_recoverable(client):
    import secrets

    token = client.post("/api/v1/enrollment-tokens", json={"department": "Recoverable enrollment"}).json()["token"]
    body = {"token": token, "agent_key": secrets.token_hex(32), "hostname": "RESPONSE-LOSS-TEST"}
    first = client.post("/api/v1/agents/enroll", json=body)
    assert first.status_code == 201
    retried = client.post("/api/v1/agents/enroll", json=body)
    assert retried.status_code == 201
    assert first.json()["endpoint_id"] == retried.json()["endpoint_id"]
    assert first.json()["agent_token"] == body["agent_key"]
    assert client.post("/api/v1/agents/enroll", json=body | {"agent_key": secrets.token_hex(32)}).status_code == 401
