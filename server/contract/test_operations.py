import json
from datetime import datetime, timezone, timedelta
from uuid import uuid4
import pytest
from sqlalchemy import select
from harness import TestClient
from test_system import client, make_agent, make_policy
from test_enterprise import user, login
from app.database import Session, Endpoint, Incident, Event, OperationalAlert, Publication, Role, RolePermission, User, UserRole, now
from app.watchdog import evaluate
from app.main import app


def run_monitor(clock=None):
    with Session() as db:
        return evaluate(db, clock)


def test_offline_alert_dedup_ack_resolve_and_reopen(client):
    i, headers, _ = make_agent(client, "Operations-" + str(uuid4()))
    with Session() as db:
        db.get(Endpoint, i["endpoint_id"]).last_seen = "2001-01-01T00:00:00+00:00"
        db.commit()
    run_monitor()
    run_monitor()
    with Session() as db:
        alerts = list(db.scalars(select(OperationalAlert).where(OperationalAlert.key == "offline:" + i["endpoint_id"])))
        assert len(alerts) == 1 and alerts[0].status == "open"
        aid = alerts[0].id
    assert (
        client.post(
            "/api/v1/operations/alerts/" + aid + "/acknowledge",
            json={"comment": "Investigating synthetic lost heartbeat"},
        ).status_code
        == 200
    )
    run_monitor()
    with Session() as db:
        assert db.get(OperationalAlert, aid).status == "acknowledged"
    assert client.post("/api/v1/agents/heartbeat", headers=headers, json={"agent_version": "0.2.0"}).status_code == 200
    run_monitor()
    with Session() as db:
        assert db.get(OperationalAlert, aid).status == "resolved"
    with Session() as db:
        db.get(Endpoint, i["endpoint_id"]).last_seen = "2001-01-01T00:00:00+00:00"
        db.commit()
    run_monitor()
    with Session() as db:
        alert = db.get(OperationalAlert, aid)
        assert alert.status == "open" and alert.episodes == 2


def test_disabled_agents_do_not_create_offline_alert(client):
    i, h, _ = make_agent(client, "Disabled-" + str(uuid4()))
    with Session() as db:
        endpoint = db.get(Endpoint, i["endpoint_id"])
        endpoint.last_seen = "2001-01-01T00:00:00+00:00"
        endpoint.enabled = False
        db.commit()
    run_monitor()
    with Session() as db:
        assert not db.scalar(select(OperationalAlert).where(OperationalAlert.key == "offline:" + i["endpoint_id"]))


def test_policy_ack_mismatch_and_recovery(client):
    department = "Policy feedback " + str(uuid4())
    i, h, _ = make_agent(client, department)
    p = make_policy(client, department=department, condition="any", value=str(uuid4()))
    client.post("/api/v1/policies/" + p["id"] + "/status", json={"status": "active"})
    with Session() as db:
        db.get(Endpoint, i["endpoint_id"]).enrolled_at = "2001-01-01T00:00:00+00:00"
        db.get(Publication, p["id"]).published_at = "2001-01-01T00:00:00+00:00"
        db.commit()
    run_monitor()
    key = "policy:" + i["endpoint_id"] + ":" + p["id"]
    with Session() as db:
        assert db.scalar(select(OperationalAlert).where(OperationalAlert.key == key)).status == "open"
    client.post(
        "/api/v1/agents/heartbeat", headers=h, json={"policy_state": {p["id"]: {"version": 1, "status": "audit"}}}
    )
    run_monitor()
    with Session() as db:
        assert db.scalar(select(OperationalAlert).where(OperationalAlert.key == key)).status == "resolved"


def test_sla_alert_resolves_after_case_closure(client):
    i, h, _ = make_agent(client)
    p = make_policy(client, condition="any", value=str(uuid4()))
    client.post("/api/v1/policies/" + p["id"] + "/status", json={"status": "active"})
    client.post(
        "/api/v1/agents/events:batch",
        headers=h,
        json={
            "events": [{"event_id": str(uuid4()), "event_type": "usb.connected", "occurred_at": now(), "details": {}}]
        },
    )
    with Session() as db:
        incident = db.scalar(
            select(Incident).where(Incident.endpoint_id == i["endpoint_id"], Incident.policy_id == p["id"])
        )
        incident.created_at = "2001-01-01T00:00:00+00:00"
        incident_id = incident.id
        db.commit()
    run_monitor()
    with Session() as db:
        assert db.scalar(select(OperationalAlert).where(OperationalAlert.key == "sla:" + incident_id)).status == "open"
    client.post(
        "/api/v1/incidents/" + incident_id + "/actions",
        json={
            "status": "closed",
            "comment": "Synthetic investigation finished",
            "resolution": "No actual leak; test fixture",
        },
    )
    run_monitor()
    with Session() as db:
        assert (
            db.scalar(select(OperationalAlert).where(OperationalAlert.key == "sla:" + incident_id)).status == "resolved"
        )


def test_backup_service_scope_idempotency_and_future_validation(client, monkeypatch):
    monkeypatch.setenv("DLP_BACKUP_REPORT_TOKEN", "test-backup-only-token")
    body = {
        "run_id": str(uuid4()),
        "kind": "backup",
        "status": "succeeded",
        "occurred_at": now(),
        "archive_name": "synthetic.dump",
        "sha256": "a" * 64,
        "size": 128,
    }
    assert client.post("/api/v1/operations/backups/report", json=body).status_code == 401
    headers = {"Authorization": "Bearer test-backup-only-token"}
    assert client.post("/api/v1/operations/backups/report", headers=headers, json=body).json()["duplicate"] is False
    assert client.post("/api/v1/operations/backups/report", headers=headers, json=body).json()["duplicate"] is True
    assert (
        client.post("/api/v1/operations/backups/report", headers=headers, json=body | {"size": 256}).status_code == 409
    )
    future = (datetime.now(timezone.utc) + timedelta(days=1)).isoformat()
    assert (
        client.post(
            "/api/v1/operations/backups/report",
            headers=headers,
            json=body | {"run_id": str(uuid4()), "occurred_at": future},
        ).status_code
        == 422
    )
    with TestClient(app) as service:
        assert service.get("/api/v1/users", headers=headers).status_code == 401
    assert (
        client.post(
            "/api/v1/operations/backups/report",
            headers=headers,
            json=body | {"run_id": str(uuid4()), "kind": "restore"},
        ).status_code
        == 422
    )


def test_access_change_revokes_sessions_and_rejects_stale_edit(client):
    name, password, user_id = user(client)
    with TestClient(app) as staff:
        login(staff, name, password)
        row = next(r for r in client.get("/api/v1/users").json() if r["id"] == user_id)
        update = {
            "role": "admin",
            "department": "Scoped Department",
            "name": "Department officer",
            "expected_version": row["access_version"],
            "reason": "Approved change of responsibility",
        }
        r = client.put("/api/v1/users/" + user_id + "/access", json=update)
        assert r.status_code == 200, r.text
        assert staff.get("/api/v1/auth/me").status_code == 401
        assert client.put("/api/v1/users/" + user_id + "/access", json=update).status_code == 409
        login(staff, name, password)
        assert staff.get("/api/v1/events").status_code == 200


def test_one_role_only_and_own_details(client):
    """There is one role; a role that no longer exists is refused. Duties are not separated: an administrator may
    edit his own details, but stays an administrator."""
    me = client.get("/api/v1/auth/me").json()
    body = {
        "role": "admin",
        "department": "ИБ",
        "name": me["name"],
        "expected_version": me["access_version"],
        "reason": "Own department entered",
    }
    r = client.put("/api/v1/users/" + me["id"] + "/access", json=body)
    assert r.status_code == 200, r.text
    login(client, "admin", "Test-Password-Only-123!")  # own access changed: own sessions are revoked too
    name, password, uid = user(client)
    row = next(r for r in client.get("/api/v1/users").json() if r["id"] == uid)
    for role in ("manager", "analyst", "system_admin", "auditor"):
        r = client.put("/api/v1/users/" + uid + "/access", json=body | {"role": role, "expected_version": row["access_version"]})
        assert r.status_code == 422, role
    assert client.post("/api/v1/users", json={"username": "x-" + uuid4().hex[:6], "name": "X", "password": "Some-Password-123456!",
                                              "role": "auditor"}).status_code == 422


def test_editing_details_preserves_legacy_access_roles(client):
    _, _, user_id = user(client)
    suffix = uuid4().hex[:8]
    primary, extra = "legacy-primary-" + suffix, "legacy-extra-" + suffix
    with Session() as db:
        db.add_all([Role(id=primary, name="Legacy primary"), Role(id=extra, name="Legacy extra")])
        db.flush()
        db.query(UserRole).filter_by(user_id=user_id).delete()
        db.get(User, user_id).role = primary
        db.add_all([UserRole(user_id=user_id, role_id=primary), UserRole(user_id=user_id, role_id=extra),
                    RolePermission(role_id=primary, permission_id="audit"), RolePermission(role_id=extra, permission_id="reports")])
        db.commit()
    try:
        row = next(r for r in client.get("/api/v1/users").json() if r["id"] == user_id)
        path = "/api/v1/users/" + user_id + "/access"
        edit = {"name": "Legacy officer", "department": "Audit Department", "reason": "Record updated department"}
        result = client.put(path, json=edit | {"expected_version": row["access_version"]})
        assert result.status_code == 200, result.text
        preserved = result.json()
        assert preserved["role"] == primary
        assert set(preserved["roles"]) == {primary, extra}
        assert set(preserved["permissions"]) == {"audit", "reports"}

        result = client.put(path, json=edit | {"expected_version": preserved["access_version"], "role": "admin"})
        assert result.status_code == 200, result.text
        assert result.json()["roles"] == ["admin"]
    finally:
        with Session() as db:
            db.get(User, user_id).role = "admin"
            db.query(UserRole).filter(UserRole.role_id.in_([primary, extra])).delete()
            db.query(RolePermission).filter(RolePermission.role_id.in_([primary, extra])).delete()
            db.query(Role).filter(Role.id.in_([primary, extra])).delete()
            db.commit()


def test_readiness_export_integrity(client):
    report = client.get("/api/v1/operations/readiness/download")
    assert report.status_code == 200, report.text
    body = report.json()
    assert body["report"]["schema"] == "university-dlp.readiness.v1"
    assert client.post("/api/v1/operations/readiness/verify", json=body).json()["valid"] is True
    assert (
        client.post("/api/v1/operations/readiness/verify", json=body | {"hmac_sha256": "қате қолтаңба"}).json()["valid"]
        is False
    )
    body["report"]["fleet"]["offline"] = 123456
    assert client.post("/api/v1/operations/readiness/verify", json=body).json()["valid"] is False
    client.post("/api/v1/auth/logout")
    assert client.get("/api/v1/operations/readiness").status_code == 401
    assert client.get("/api/v1/operations/backups").status_code == 401


def test_readiness_counts_registered_agents_only(client):
    """The fleet of the readiness snapshot is the registered computers, as the monitor and the licence count them. A
    record whose registration was revoked stays enabled, with its last contact, for the history: it is neither an
    enabled agent, nor one without contact, nor a computer the published policies cover."""
    settings = client.get("/api/v1/operations/monitor-config").json()
    # A day of silence before a computer counts as offline: no agent of the other scenarios crosses the line while this
    # one runs, so the snapshot changes only by what the scenario does.
    assert client.put("/api/v1/operations/monitor-config", json=settings | {"offline_seconds": 86400}).status_code == 200
    department = "Revoked " + str(uuid4())
    i, _, _ = make_agent(client, department)
    p = make_policy(client, department=department, condition="any", value=str(uuid4()))
    assert client.post("/api/v1/policies/" + p["id"] + "/status", json={"status": "active"}).status_code == 200
    try:
        with Session() as db:
            db.get(Endpoint, i["endpoint_id"]).last_seen = "2001-01-01T00:00:00+00:00"
            db.commit()

        def snapshot():
            report = client.get("/api/v1/operations/readiness").json()
            return report["fleet"], next(row["targeted_endpoints"] for row in report["coverage"] if row["channel"] == "usb")

        fleet, targeted = snapshot()
        r = client.post("/api/v1/endpoints/" + i["endpoint_id"] + "/unregister", json={"reason": "Устаревшая запись после переустановки"})
        assert r.status_code == 200, r.text
        after, targeted_after = snapshot()
        assert after == fleet | {"registered": fleet["registered"] - 1, "enabled": fleet["enabled"] - 1, "offline": fleet["offline"] - 1}, (fleet, after)
        assert targeted_after == targeted - 1
    finally:
        client.post("/api/v1/policies/" + p["id"] + "/status", json={"status": "paused"})
        assert client.put("/api/v1/operations/monitor-config", json=settings).status_code == 200


@pytest.mark.parametrize(("channel", "capability"), [("screen", "screen.capture"), ("web", "web.upload")])
def test_readiness_counts_channel_policies_and_observers(client, channel, capability):
    def channel_coverage():
        response = client.get("/api/v1/operations/readiness")
        assert response.status_code == 200, response.text
        return next(row for row in response.json()["coverage"] if row["channel"] == channel)

    before = channel_coverage()
    department = f"{channel} coverage " + uuid4().hex
    device, headers, _ = make_agent(client, department)
    policy = make_policy(client, department=department, channel=channel, condition="classifier", value="kz_iin", mode="audit", inspect_content=True)
    path = "/api/v1/policies/" + policy["id"] + "/status"
    try:
        published = client.post(path, json={"status": "active"})
        assert published.status_code == 200, published.text
        heartbeat = client.post("/api/v1/agents/heartbeat", headers=headers, json={"agent_version": "0.9.13", "capabilities": [capability]})
        assert heartbeat.status_code == 200, heartbeat.text
        after = channel_coverage()
        assert after["published_policies"] == before["published_policies"] + 1
        assert after["targeted_endpoints"] == before["targeted_endpoints"] + 1
        assert after["online_agent_observers"] >= 1
    finally:
        client.post(path, json={"status": "archived"})
        client.post("/api/v1/endpoints/" + device["endpoint_id"] + "/unregister", json={"reason": "End of the coverage test"})


def test_clipboard_observers_need_current_acknowledgement(client):
    def observers():
        response = client.get("/api/v1/operations/readiness")
        assert response.status_code == 200, response.text
        return next(row["online_agent_observers"] for row in response.json()["coverage"] if row["channel"] == "clipboard")

    baseline = observers()
    department = "Clipboard readiness " + uuid4().hex
    device, headers, _ = make_agent(client, department)
    policy = make_policy(client, department=department, channel="clipboard", condition="classifier", value="kz_iin",
                         mode="audit", inspect_content=True)
    path = f"/api/v1/policies/{policy['id']}/status"
    try:
        published = client.post(path, json={"status": "active"})
        assert published.status_code == 200, published.text

        def heartbeat(receipt=None):
            body = {"agent_version": "0.9.15", "capabilities": ["clipboard.copy"]}
            if receipt is not None:
                body["policy_state"] = {policy["id"]: receipt}
            response = client.post("/api/v1/agents/heartbeat", headers=headers, json=body)
            assert response.status_code == 200, response.text

        def check(state, confirmed):
            assert observers() == baseline + confirmed
            endpoint = client.get(f"/api/v1/endpoints/{device['endpoint_id']}").json()
            detail = next(row for row in endpoint["policies"] if row["id"] == policy["id"])
            assert detail["delivery_state"] == state
            report = client.get("/api/v1/reports/operational", params={"department": department}).json()
            delivery = next(row for row in report["policy_application"] if row["policy_id"] == policy["id"])
            assert delivery["targeted"] == 1 and delivery["confirmed"] == confirmed

        heartbeat()
        check("not_reported", 0)
        heartbeat({"version": policy["version"], "status": "failed"})
        check("failed", 0)
        heartbeat({"version": policy["version"], "status": "audit"})
        check("audit", 1)
        edited = client.put(f"/api/v1/policies/{policy['id']}?expected_version={policy['version']}",
                            json=policy | {"value": "iban_kz"})
        assert edited.status_code == 200, edited.text
        check("audit", 1)
        published = client.post(path, json={"status": "active"})
        assert published.status_code == 200, published.text
        check("version_mismatch", 0)
        heartbeat({"version": edited.json()["version"], "status": "audit"})
        check("audit", 1)
        heartbeat()
        check("not_reported", 0)
    finally:
        client.post(path, json={"status": "archived"})
        client.post(f"/api/v1/endpoints/{device['endpoint_id']}/unregister", json={"reason": "End of the coverage test"})


def test_monitor_settings_validate_priorities(client):
    data = client.get("/api/v1/operations/monitor-config").json()
    assert client.put("/api/v1/operations/monitor-config", json=data | {"offline_seconds": 1}).status_code == 422
    assert (
        client.put(
            "/api/v1/operations/monitor-config", json=data | {"critical_minutes": 9999, "high_minutes": 60}
        ).status_code
        == 422
    )
    assert client.put("/api/v1/operations/monitor-config", json=data).status_code == 200


def test_access_revision_survives_change_back_to_original(client):
    name, password, uid = user(client)
    original = next(r for r in client.get("/api/v1/users").json() if r["id"] == uid)
    fields = {
        "role": "admin",
        "department": "Temporary department",
        "name": original["name"],
        "expected_version": original["access_version"],
        "reason": "Approved temporary transfer",
    }
    first = client.put("/api/v1/users/" + uid + "/access", json=fields).json()
    restored = client.put(
        "/api/v1/users/" + uid + "/access",
        json=fields
        | {"role": original["role"], "department": original["department"], "expected_version": first["access_version"]},
    )
    assert restored.status_code == 200
    assert restored.json()["access_version"] != original["access_version"]
    assert client.put("/api/v1/users/" + uid + "/access", json=fields).status_code == 409


def test_large_backup_metadata_uses_64_bit_size(client, monkeypatch):
    monkeypatch.setenv("DLP_BACKUP_REPORT_TOKEN", "large-test-token")
    body = {
        "run_id": str(uuid4()),
        "kind": "backup",
        "status": "succeeded",
        "occurred_at": now(),
        "archive_name": "synthetic-large.dump",
        "sha256": "b" * 64,
        "size": 12 * 1024**3,
    }
    r = client.post(
        "/api/v1/operations/backups/report", headers={"Authorization": "Bearer large-test-token"}, json=body
    )
    assert r.status_code == 200, r.text
    assert (
        next(b for b in client.get("/api/v1/operations/backups").json() if b["id"] == body["run_id"])["size"]
        == body["size"]
    )


def test_missing_policy_and_observer_are_visible(client):
    department = "Uncovered " + str(uuid4())
    i, h, _ = make_agent(client, department)
    with Session() as db:
        db.get(Endpoint, i["endpoint_id"]).enrolled_at = "2001-01-01T00:00:00+00:00"
        db.commit()
    run_monitor()
    with Session() as db:
        assert (
            db.scalar(select(OperationalAlert).where(OperationalAlert.key == "coverage:" + i["endpoint_id"])).status
            == "open"
        )
    p = make_policy(client, department=department, condition="any", value=str(uuid4()))
    client.post("/api/v1/policies/" + p["id"] + "/status", json={"status": "active"})
    with Session() as db:
        db.get(Publication, p["id"]).published_at = "2001-01-01T00:00:00+00:00"
        db.commit()
    client.post(
        "/api/v1/agents/heartbeat",
        headers=h,
        json={"policy_state": {p["id"]: {"version": 1, "status": "audit"}}, "capabilities": []},
    )
    run_monitor()
    with Session() as db:
        assert (
            db.scalar(select(OperationalAlert).where(OperationalAlert.key == "coverage:" + i["endpoint_id"])).status
            == "resolved"
        )
        assert (
            db.scalar(
                select(OperationalAlert).where(OperationalAlert.key == "observer:" + i["endpoint_id"] + ":usb")
            ).status
            == "open"
        )


def test_background_monitor_runs_without_manual_check(monkeypatch):
    import time, os

    monkeypatch.setenv("DLP_MONITOR_ENABLED", "true")
    monkeypatch.setenv("DLP_MONITOR_INTERVAL_SECONDS", "15")
    with TestClient(app) as c:
        login(c, "admin", os.environ["DLP_ADMIN_PASSWORD"])
        i, h, _ = make_agent(c, "Background monitor " + str(uuid4()))
        with Session() as db:
            db.get(Endpoint, i["endpoint_id"]).last_seen = "2001-01-01T00:00:00+00:00"
            db.commit()
        cutoff = time.monotonic() + 22
        while time.monotonic() < cutoff:
            with Session() as db:
                alert = db.scalar(select(OperationalAlert).where(OperationalAlert.key == "offline:" + i["endpoint_id"]))
                if alert:
                    assert alert.status == "open"
                    break
            time.sleep(0.25)
        else:
            raise AssertionError("Background monitor did not detect lost heartbeat")


def test_offline_threshold_is_shared_by_registry_and_monitor(client):
    config = client.get("/api/v1/operations/monitor-config").json()
    i, h, _ = make_agent(client, "Shared offline threshold")
    with Session() as db:
        endpoint = db.get(Endpoint, i["endpoint_id"])
        hostname = endpoint.hostname
        endpoint.last_seen = (datetime.now(timezone.utc) - timedelta(seconds=240)).isoformat()
        db.commit()
    try:
        assert (
            client.put("/api/v1/operations/monitor-config", json=config | {"offline_seconds": 360}).status_code == 200
        )
        assert client.get("/api/v1/endpoints?q=" + hostname).json()[0]["status"] == "active"
        run_monitor()
        with Session() as db:
            assert not db.scalar(
                select(OperationalAlert).where(
                    OperationalAlert.key == "offline:" + i["endpoint_id"], OperationalAlert.status != "resolved"
                )
            )
        client.put("/api/v1/operations/monitor-config", json=config | {"offline_seconds": 180})
        assert client.get("/api/v1/endpoints?q=" + hostname).json()[0]["status"] == "offline"
    finally:
        client.put("/api/v1/operations/monitor-config", json=config)


def test_offline_alarm_counts_working_hours_only(client):
    """DR-03: a computer silent outside working hours is not an alarm; the part of the silence in working hours is."""
    config = client.get("/api/v1/operations/monitor-config").json()
    assert config["work_hours_enabled"] == 0  # off until the university sets its hours
    i, h, _ = make_agent(client, "Working hours")
    with Session() as db:
        endpoint = db.get(Endpoint, i["endpoint_id"])
        endpoint.last_seen = (datetime.now(timezone.utc) - timedelta(hours=3)).isoformat()
        db.commit()
    key = "offline:" + i["endpoint_id"]

    def alarmed():
        with Session() as db:
            return bool(db.scalar(select(OperationalAlert).where(OperationalAlert.key == key, OperationalAlert.status != "resolved")))

    local_weekday = (datetime.now(timezone.utc) + timedelta(hours=5)).weekday()
    other_days = 127 & ~(1 << local_weekday) & ~(1 << ((local_weekday - 1) % 7))
    try:
        bad = config | {"work_hours_enabled": 1, "work_day_start_minute": 600, "work_day_end_minute": 540}
        assert client.put("/api/v1/operations/monitor-config", json=bad).status_code == 422
        # Working days are neither today nor yesterday: three hours of silence fell outside them.
        quiet = config | {"work_hours_enabled": 1, "work_day_start_minute": 0, "work_day_end_minute": 1440, "work_days_mask": other_days}
        assert client.put("/api/v1/operations/monitor-config", json=quiet).status_code == 200
        run_monitor()
        assert not alarmed()
        # Every hour of every day is working time: the same silence is an alarm.
        assert client.put("/api/v1/operations/monitor-config", json=quiet | {"work_days_mask": 127}).status_code == 200
        run_monitor()
        assert alarmed()
    finally:
        client.put("/api/v1/operations/monitor-config", json=config)
        run_monitor()
