"""0.4.0: regression tests for the audited defects and the specification section 10 entities."""

import os
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone, timedelta
from time import monotonic, sleep
from uuid import uuid4

import pytest
from sqlalchemy import insert, select, func, text
from harness import TestClient
from test_system import client, make_agent, make_policy
from test_enterprise import user, login, future
from app.database import (
    Session,
    Event,
    Incident,
    IncidentEvent,
    IncidentAction,
    PolicyAssignment,
    UserRole,
    RolePermission,
    Endpoint,
    EndpointGroupMember,
    DeviceInventory,
    AgentVersion,
    Notification,
    now,
)
from app.registry import AGENT_TARGET_DEFAULT


def publish(c, **kwargs):
    p = make_policy(c, **kwargs)
    r = c.post("/api/v1/policies/" + p["id"] + "/status", json={"status": "active"})
    assert r.status_code == 200, r.text
    return p


def send(c, headers, event_type, details):
    e = {"event_id": str(uuid4()), "event_type": event_type, "occurred_at": now(), "details": details}
    r = c.post("/api/v1/agents/events:batch", headers=headers, json={"events": [e]})
    assert r.status_code == 200, r.text
    return e["event_id"], r.json()


def stored(c, endpoint_id, event_id):
    return next(
        x
        for x in c.get("/api/v1/events", params={"endpoint_id": endpoint_id, "limit": 500}).json()["items"]
        if x["id"] == event_id
    )


def department():
    return "Dept-" + uuid4().hex[:8]


# ---------- audited defects ----------


def test_exceptions_apply_to_locally_inspected_content(client):
    dept = department()
    i, h, _ = make_agent(client, dept)
    p = publish(
        client,
        channel="file",
        condition="keyword",
        value="секретно",
        inspect_content=True,
        exceptions=["public"],
        department=dept,
    )
    local = [{"policy_id": p["id"], "version": p["version"]}]
    hit, _ = send(
        client,
        h,
        "file.inspected",
        {"path": "C:\\share\\other\\a.txt", "inspection_status": "inspected", "local_rule_matches": local},
    )
    excluded, _ = send(
        client,
        h,
        "file.inspected",
        {"path": "C:\\share\\public\\a.txt", "inspection_status": "inspected", "local_rule_matches": local},
    )
    wrong_channel, _ = send(
        client,
        h,
        "usb.volume_connected",
        {"serial": "X-" + uuid4().hex, "inspection_status": "inspected", "local_rule_matches": local},
    )
    not_inspected, _ = send(
        client,
        h,
        "file.inspected",
        {"path": "C:\\share\\other\\b.txt", "inspection_status": "not_inspected", "local_rule_matches": local},
    )
    assert stored(client, i["endpoint_id"], hit)["matches"]
    assert not stored(client, i["endpoint_id"], excluded)["matches"]
    assert not stored(client, i["endpoint_id"], wrong_channel)["matches"]
    assert not stored(client, i["endpoint_id"], not_inspected)["matches"]


def test_a_local_match_of_an_earlier_version_of_the_same_rule_counts(client):
    """A laptop offline finds the word under version 1 and keeps the event; meanwhile the officer publishes version 2
    with another severity. The server cannot see the content: the match the agent made is the only evidence, and it was
    dropped because it named version 1 — no match, no incident. An earlier version that looked for the same content
    counts; one that looked for other words does not."""
    dept = department()
    i, h, _ = make_agent(client, dept)
    word = "секретно-" + uuid4().hex[:6]
    p = publish(client, channel="file", condition="keyword", value=word, inspect_content=True, department=dept, severity="medium", create_incident=True)

    def republish(**change):
        current = next(x for x in client.get("/api/v1/policies").json() if x["id"] == p["id"])
        edited = client.put(f"/api/v1/policies/{p['id']}?expected_version={current['version']}", json=current | change)
        assert edited.status_code == 200, edited.text
        assert client.post("/api/v1/policies/" + p["id"] + "/status", json={"status": "active"}).status_code == 200
        return edited.json()["version"]

    def inspected(version):
        event, _ = send(client, h, "file.inspected", {"path": "C:\\share\\" + uuid4().hex + ".txt", "inspection_status": "inspected",
                                                       "local_rule_matches": [{"policy_id": p["id"], "version": version}]})
        return stored(client, i["endpoint_id"], event)

    try:
        assert republish(severity="high") == 2
        late = inspected(1)
        assert [(m["id"], m["version"]) for m in late["matches"]] == [(p["id"], 2)], late["matches"]
        assert late["severity"] == "high"
        opened = [x for x in client.get("/api/v1/incidents").json() if x["policy_id"] == p["id"]]
        assert len(opened) == 1 and late["id"] in opened[0]["event_ids"], opened
        # Other words from version 3 on: what the agent found under version 2 is no evidence for them.
        assert republish(value=word + "-иное") == 3
        assert not inspected(2)["matches"]
        assert inspected(3)["matches"]
        # A version the server never published is no evidence either.
        assert not inspected(9)["matches"]
    finally:
        client.post("/api/v1/policies/" + p["id"] + "/status", json={"status": "paused"})


def test_usb_without_serial_is_not_trusted(client):
    dept = department()
    i, h, _ = make_agent(client, dept)
    p = publish(client, channel="usb", condition="untrusted", department=dept)
    blank, _ = send(client, h, "usb.volume_connected", {"serial": "", "model": "NoName"})
    missing, _ = send(client, h, "usb.volume_connected", {"model": "NoName"})
    removed, _ = send(client, h, "usb.volume_removed", {"path": "E:", "trusted": False})
    for event_id in (blank, missing):
        row = stored(client, i["endpoint_id"], event_id)
        assert any(m["id"] == p["id"] for m in row["matches"])
        assert row["details"]["trusted"] is False and row["details"]["trust_basis"] == "no_serial"
    # A removal carries no identity: the agent's own claim is still ignored.
    assert "trusted" not in stored(client, i["endpoint_id"], removed)["details"]


def test_incident_action_keeps_assignee_and_resolution(client):
    dept = department()
    i, h, _ = make_agent(client, dept)
    p = publish(client, channel="usb", condition="any", department=dept)
    send(client, h, "usb.volume_connected", {"serial": "S-" + uuid4().hex})
    incident = next(x for x in client.get("/api/v1/incidents").json() if x["policy_id"] == p["id"])
    url = "/api/v1/incidents/" + incident["id"] + "/actions"
    assert client.post(url, json={"status": "assigned", "comment": "assign", "assignee": "Иванов"}).status_code == 200
    r = client.post(url, json={"status": "confirmed", "comment": "confirmed", "resolution": "Носитель изъят"}).json()
    assert r["assignee"] == "Иванов" and r["resolution"] == "Носитель изъят"
    r = client.post(url, json={"status": "closed", "comment": "closing"})
    assert r.status_code == 200 and r.json()["assignee"] == "Иванов" and r.json()["resolution"] == "Носитель изъят"
    assert (
        client.post(url, json={"status": "investigating", "comment": "reopen", "assignee": ""}).json()["assignee"] == ""
    )
    with Session() as db:
        actions = list(
            db.scalars(
                select(IncidentAction).where(IncidentAction.incident_id == incident["id"]).order_by(IncidentAction.at)
            )
        )
        assert [a.status for a in actions] == ["new", "assigned", "confirmed", "closed", "investigating"]
        assert (
            db.scalar(
                select(func.count()).select_from(IncidentEvent).where(IncidentEvent.incident_id == incident["id"])
            )
            == 1
        )


def test_retention_purge_handles_large_volume_and_keeps_linked_events(client):
    dept = department()
    i, h, _ = make_agent(client, dept)
    p = publish(client, channel="usb", condition="any", department=dept)
    linked, _ = send(client, h, "usb.volume_connected", {"serial": "KEEP-" + uuid4().hex})
    old = (datetime.now(timezone.utc) - timedelta(days=400)).isoformat()
    total = 35000  # above SQLite's 32 766 bound-parameter limit that broke the ID-list implementation
    rows = [
        {
            "id": str(uuid4()),
            "endpoint_id": i["endpoint_id"],
            "event_type": "file.created",
            "occurred_at": old,
            "received_at": old,
            "username": "",
            "severity": "low",
            "outcome": "audit",
            "details": {},
            "matches": [],
        }
        for _ in range(total)
    ]
    with Session() as db:
        for start in range(0, total, 5000):
            db.execute(insert(Event), rows[start : start + 5000])
        db.get(Event, linked).received_at = old
        db.commit()
    assert client.get("/api/v1/settings/retention").json()["eligible"]["events"] >= total
    r = client.post("/api/v1/settings/retention/purge", json={"confirmation": "DELETE_EXPIRED_DATA"})
    assert r.status_code == 200 and r.json()["events"] >= total, r.text
    with Session() as db:
        assert db.scalar(select(func.count()).select_from(Event).where(Event.endpoint_id == i["endpoint_id"])) == 1
        assert db.get(Event, linked) is not None
    assert client.get("/api/v1/settings/retention").json()["eligible"]["events"] == 0


def test_audit_mode_registers_without_warning_alert_warns(client):
    quiet, loud = department(), department()
    _, hq, _ = make_agent(client, quiet)
    _, hl, _ = make_agent(client, loud)
    pq = publish(client, channel="usb", condition="any", mode="audit", department=quiet)
    pl = publish(client, channel="usb", condition="any", mode="alert", department=loud)
    send(client, hq, "usb.volume_connected", {"serial": "Q"})
    send(client, hl, "usb.volume_connected", {"serial": "L"})
    with Session() as db:

        def counts(policy_id):
            incidents = db.scalar(select(func.count()).select_from(Incident).where(Incident.policy_id == policy_id))
            warnings = db.scalar(
                select(func.count())
                .select_from(Notification)
                .join(Incident, Notification.incident_id == Incident.id)
                .where(Incident.policy_id == policy_id)
            )
            return incidents, warnings

        assert counts(pq["id"]) == (1, 0)
        assert counts(pl["id"]) == (1, 1)


# ---------- section 10 entities ----------


def test_role_catalog_has_one_role(client):
    """By decision of the project owner there is one role, the administrator (the information security officer),
    holding every permission; roles that existed before are refused."""
    roles = client.get("/api/v1/roles").json()
    assert [r["id"] for r in roles] == ["admin"]
    granted = {p["id"] for p in roles[0]["permissions"]}
    assert {"read", "users", "audit", "policies", "publish", "settings"} <= granted
    assert {"watch", "watch_approve", "recordings", "watch_audit"} <= granted  # screen recording, returned on 24 Nov 2026
    name = "one-" + uuid4().hex[:8]
    body = {"username": name, "name": "One role", "password": "One-Role-Password-123!", "role": "admin"}
    assert client.post("/api/v1/users", json=body | {"extra_roles": ["auditor"]}).status_code == 422
    assert client.post("/api/v1/users", json=body | {"role": "analyst"}).status_code == 422
    r = client.post("/api/v1/users", json=body)
    assert r.status_code == 201 and r.json()["roles"] == ["admin"], r.text
    with Session() as db:
        assert set(db.scalars(select(UserRole.role_id).where(UserRole.user_id == r.json()["id"]))) == {"admin"}


def test_device_groups_scope_policies_and_filters(client):
    dept = department()
    second = "Group-" + uuid4().hex[:8]
    i, h, _ = make_agent(client, dept)
    other, ho, _ = make_agent(client, dept)
    assert (
        client.post("/api/v1/endpoint-groups", json={"name": second, "description": "Second membership"}).status_code
        == 201
    )
    assert client.post("/api/v1/endpoint-groups", json={"name": second}).status_code == 409
    r = client.put("/api/v1/endpoints/" + i["endpoint_id"] + "/groups", json={"groups": ["Общая", second]})
    assert r.status_code == 200 and r.json()["groups"] == sorted(["Общая", second]), r.text
    p = publish(client, channel="usb", condition="any", department=dept, group=second)
    assert p["id"] in [x["id"] for x in client.get("/api/v1/agents/policy", headers=h).json()["policies"]]
    assert p["id"] not in [x["id"] for x in client.get("/api/v1/agents/policy", headers=ho).json()["policies"]]
    listed = client.get("/api/v1/endpoints", params={"group": second}).json()
    assert [e["id"] for e in listed] == [i["endpoint_id"]] and second in listed[0]["groups"]
    assert any(d["name"] == dept and d["endpoints"] == 2 for d in client.get("/api/v1/departments").json())
    assert any(g["name"] == second and g["endpoints"] == 1 for g in client.get("/api/v1/endpoint-groups").json())
    assert client.put("/api/v1/endpoints/" + i["endpoint_id"] + "/groups", json={"groups": ["  "]}).status_code == 422
    with Session() as db:
        assert (
            db.scalar(
                select(func.count())
                .select_from(EndpointGroupMember)
                .where(EndpointGroupMember.endpoint_id == i["endpoint_id"])
            )
            == 2
        )


def test_policy_assignments_follow_publication(client):
    dept = department()
    p = publish(client, channel="usb", condition="any", department=dept, group="Общая")
    with Session() as db:
        rows = {
            (a.target_type, a.target, a.version)
            for a in db.scalars(select(PolicyAssignment).where(PolicyAssignment.policy_id == p["id"]))
        }
    assert rows == {("department", dept, 1), ("group", "Общая", 1)}
    listed = next(x for x in client.get("/api/v1/policies").json() if x["id"] == p["id"])
    assert {a["target_type"] for a in listed["assignments"]} == {"department", "group"}
    client.post("/api/v1/policies/" + p["id"] + "/status", json={"status": "paused"})
    with Session() as db:
        assert not list(db.scalars(select(PolicyAssignment).where(PolicyAssignment.policy_id == p["id"])))


def test_policy_effective_date_delays_delivery(client):
    dept = department()
    i, h, _ = make_agent(client, dept)
    later = (datetime.now(timezone.utc) + timedelta(days=2)).isoformat()
    p = publish(client, channel="usb", condition="any", department=dept, effective_from=later)
    assert p["id"] not in [x["id"] for x in client.get("/api/v1/agents/policy", headers=h).json()["policies"]]
    event_id, _ = send(client, h, "usb.volume_connected", {"serial": "EARLY"})
    assert not stored(client, i["endpoint_id"], event_id)["matches"]
    edited = client.put(
        "/api/v1/policies/" + p["id"] + "?expected_version=1",
        json=p | {"effective_from": (datetime.now(timezone.utc) - timedelta(minutes=1)).isoformat()},
    )
    assert edited.status_code == 200, edited.text
    assert client.post("/api/v1/policies/" + p["id"] + "/status", json={"status": "active"}).status_code == 200
    assert p["id"] in [x["id"] for x in client.get("/api/v1/agents/policy", headers=h).json()["policies"]]
    assert client.post("/api/v1/policies", json={"name": "Bad date", "effective_from": "tomorrow"}).status_code == 422
    assert (
        client.post(
            "/api/v1/policies", json={"name": "Naive date", "effective_from": "2030-01-01T00:00:00"}
        ).status_code
        == 422
    )


def test_registration_can_be_revoked_and_history_is_kept(client):
    dept = department()
    i, h, _ = make_agent(client, dept)
    url = "/api/v1/endpoints/" + i["endpoint_id"]
    assert client.post(url + "/unregister", json={"reason": "x"}).status_code == 422
    assert client.post(url + "/unregister", json={"reason": "Компьютер списан"}).status_code == 200
    assert client.post(url + "/unregister", json={"reason": "Повторный отзыв"}).status_code == 409
    assert client.post("/api/v1/agents/heartbeat", headers=h, json={}).status_code == 401
    assert client.get(url).json()["status"] == "unregistered"
    assert [
        e["id"] for e in client.get("/api/v1/endpoints", params={"status": "unregistered", "department": dept}).json()
    ] == [i["endpoint_id"]]
    history = client.get(url + "/history").json()
    assert [c["change"] for c in history["status_changes"]] == ["Регистрация отозвана", "Зарегистрирован"]
    assert history["status_changes"][0]["details"]["reason"] == "Компьютер списан"


def test_endpoint_history_lists_recent_events(client):
    dept = department()
    i, h, _ = make_agent(client, dept)
    publish(client, channel="usb", condition="any", department=dept)
    sent = [send(client, h, "usb.volume_connected", {"serial": "H" + str(n)})[0] for n in range(3)]
    history = client.get("/api/v1/endpoints/" + i["endpoint_id"] + "/history").json()
    assert history["events_total"] == 3 and {e["id"] for e in history["events"]} == set(sent)


def test_removable_device_inventory(client):
    dept = department()
    i, h, _ = make_agent(client, dept)
    serial = "INV-" + uuid4().hex
    for _ in range(2):
        send(
            client,
            h,
            "usb.volume_connected",
            {
                "serial": serial,
                "model": "Kingston DT",
                "pnp_device_id": "USBSTOR\\DISK&VEN_K",
                "device_type": "removable_storage",
            },
        )
    send(client, h, "usb.volume_connected", {"model": "No identity"})
    rows = client.get("/api/v1/device-inventory", params={"endpoint_id": i["endpoint_id"]}).json()
    assert (
        len(rows) == 1
        and rows[0]["serial"] == serial
        and rows[0]["connections"] == 2
        and rows[0]["trusted"] is False
        and rows[0]["model"] == "Kingston DT"
    )
    client.post(
        "/api/v1/trusted-devices",
        json={
            "serial": serial,
            "name": "Approved",
            "reason": "Inventory test",
            "expires_at": future(),
            "department": dept,
        },
    )
    send(client, h, "usb.volume_connected", {"serial": serial})
    assert client.get("/api/v1/device-inventory", params={"q": serial}).json()[0]["trusted"] is True
    with Session() as db:
        assert (
            db.scalar(
                select(func.count()).select_from(DeviceInventory).where(DeviceInventory.endpoint_id == i["endpoint_id"])
            )
            == 1
        )


def test_trusted_device_can_be_limited_to_a_device_group(client):
    dept = department()
    group = "Lab-" + uuid4().hex[:8]
    serial = "GRP-" + uuid4().hex
    inside, hi, _ = make_agent(client, dept)
    outside, ho, _ = make_agent(client, dept)
    client.put("/api/v1/endpoints/" + inside["endpoint_id"] + "/groups", json={"groups": [group]})
    p = publish(client, channel="usb", condition="untrusted", department=dept)
    r = client.post(
        "/api/v1/trusted-devices",
        json={"serial": serial, "name": "Lab stick", "reason": "Group scoped", "expires_at": future(), "group": group},
    )
    assert r.status_code == 201 and r.json()["group"] == group, r.text
    a, _ = send(client, hi, "usb.volume_connected", {"serial": serial})
    b, _ = send(client, ho, "usb.volume_connected", {"serial": serial})
    assert not stored(client, inside["endpoint_id"], a)["matches"]
    assert any(m["id"] == p["id"] for m in stored(client, outside["endpoint_id"], b)["matches"])


def test_agent_version_registry_and_target(client):
    dept = department()
    i, h, _ = make_agent(client, dept)
    client.post("/api/v1/agents/heartbeat", headers=h, json={"agent_version": "0.1.9"})
    data = client.get("/api/v1/agent-versions").json()
    assert data["target"] == AGENT_TARGET_DEFAULT
    old = next(v for v in data["versions"] if v["version"] == "0.1.9")
    assert old["status"] == "outdated" and old["endpoints"] >= 1
    before = client.get("/api/v1/reports/summary").json()["outdated"]
    assert client.put("/api/v1/agent-versions/target", json={"version": "latest"}).status_code == 422
    assert client.put("/api/v1/agent-versions/target", json={"version": "0.1.9"}).status_code == 200
    try:
        assert client.get("/api/v1/reports/summary").json()["outdated"] < before
        assert client.get("/api/v1/operations/status").json()["agent_target_version"] == "0.1.9"
    finally:
        client.put("/api/v1/agent-versions/target", json={"version": AGENT_TARGET_DEFAULT})
    with Session() as db:
        assert db.scalar(select(func.count()).select_from(AgentVersion).where(AgentVersion.status == "target")) == 1


def test_concurrent_agent_targets_leave_one_version_and_contiguous_audit(client):
    with Session() as db:
        if db.get_bind().dialect.name != "postgresql":
            pytest.skip("PostgreSQL concurrency; SQLite serializes all writes")
    route = "/api/v1/agent-versions/target"
    original = client.get("/api/v1/agent-versions").json()["target"]
    first, second = (f"0.0.{uuid4().int % 10**12}" for _ in range(2))
    try:
        with TestClient() as other, ThreadPoolExecutor(max_workers=2) as workers:
            login(other, "admin", os.environ["DLP_ADMIN_PASSWORD"])
            # Hold the old target until both HTTP requests are waiting to change it.
            with Session() as gate, Session() as activity:
                gate.execute(text("SELECT version FROM agent_versions WHERE status='target' FOR UPDATE")).one()
                changes = [workers.submit(browser.put, route, json={"version": version})
                           for browser, version in ((client, first), (other, second))]
                deadline = monotonic() + 10
                waiting = 0
                while waiting < 2 and monotonic() < deadline:
                    waiting = activity.execute(text("SELECT count(*) FROM pg_stat_activity WHERE wait_event_type='Lock' "
                        "AND (query LIKE 'UPDATE agent_versions SET status=%' OR query='SELECT pg_advisory_xact_lock(841935020)')")).scalar_one()
                    activity.rollback()
                    if waiting < 2:
                        sleep(0.05)
            assert waiting == 2, "Both requests must start before the old target is released"
            for change in changes:
                response = change.result(timeout=15)
                assert response.status_code == 200, response.text

        with Session() as db:
            targets = list(db.scalars(select(AgentVersion.version).where(AgentVersion.status == "target")))
            history = dict(db.execute(text("SELECT target, details FROM audit_log WHERE action='agent.target_version_changed' "
                                           "AND target IN (:first,:second)"), {"first": first, "second": second}).all())
        assert len(targets) == 1 and targets[0] in (first, second), targets
        previous = first if targets[0] == second else second
        assert history[targets[0]]["before"] == previous and history[previous]["before"] == original
    finally:
        assert client.put(route, json={"version": original}).status_code == 200


def test_duplicate_hostname_raises_operational_alert(client):
    dept = department()
    host = "DUP-" + uuid4().hex[:8]
    ids = []
    for _ in range(2):
        token = client.post("/api/v1/enrollment-tokens", json={"department": dept}).json()["token"]
        ids.append(client.post("/api/v1/agents/enroll", json={"token": token, "hostname": host}).json()["endpoint_id"])
    client.post("/api/v1/operations/check")
    alerts = [
        a
        for a in client.get(
            "/api/v1/operations/alerts", params={"kind": "duplicate_hostname", "status": "active", "limit": 500}
        ).json()["items"]
        if sorted(a["details"]["endpoint_ids"]) == sorted(ids)
    ]
    assert len(alerts) == 1 and alerts[0]["severity"] == "medium"
    client.post("/api/v1/endpoints/" + ids[0] + "/unregister", json={"reason": "Устаревшая запись после переустановки"})
    client.post("/api/v1/operations/check")
    assert not [
        a
        for a in client.get(
            "/api/v1/operations/alerts", params={"kind": "duplicate_hostname", "status": "active", "limit": 500}
        ).json()["items"]
        if ids[0] in a["details"]["endpoint_ids"]
    ]


def test_user_notice_is_returned_once_for_opted_in_policy(client):
    dept = department()
    i, h, _ = make_agent(client, dept)
    p = publish(client, channel="usb", condition="any", department=dept, notify_user=True)
    event = {
        "event_id": str(uuid4()),
        "event_type": "usb.volume_connected",
        "occurred_at": now(),
        "details": {"serial": "N1"},
    }
    first = client.post("/api/v1/agents/events:batch", headers=h, json={"events": [event]}).json()
    assert [n["event_id"] for n in first["notices"]] == [event["event_id"]] and p["name"] in first["notices"][0]["text"]
    assert client.post("/api/v1/agents/events:batch", headers=h, json={"events": [event]}).json()["notices"] == []


# ---------- reports ----------


def test_summary_is_aggregated_and_scoped(client):
    dept = department()
    i, h, _ = make_agent(client, dept)
    p = publish(client, channel="usb", condition="any", department=dept)
    for n in range(3):
        send(client, h, "usb.volume_connected", {"serial": "SUM" + str(n)})
    send(client, h, "file.created", {"path": "C:\\x.txt"})
    # An event of the last 24 hours that may bear yesterday's date: the totals cover the dates of the chart, so the
    # two agree at any hour (a window of 24 hours counted such an event and the chart did not show it).
    _, other, _ = make_agent(client, department())
    earlier = (datetime.now(timezone.utc) - timedelta(hours=23)).isoformat()
    late = {"event_id": str(uuid4()), "event_type": "file.created", "occurred_at": earlier, "details": {"path": "C:\\y.txt"}}
    assert client.post("/api/v1/agents/events:batch", headers=other, json={"events": [late]}).status_code == 200
    s = client.get("/api/v1/reports/summary", params={"days": 1}).json()
    assert next(x for x in s["policies"] if x["id"] == p["id"])["matches"] == 3
    assert s["policies"] == sorted(s["policies"], key=lambda row: -row["matches"])
    assert next(d for d in s["departments"] if d["name"] == dept) == {"name": dept, "events": 4, "incidents": 1}
    assert (
        s["events"] == sum(t["events"] for t in s["trend"]) and s["channels"]["usb"] >= 3 and s["channels"]["file"] >= 1
    )
    assert (
        any(a["action"] == "policy.active" for a in s["admin_actions"])
        and s["agent_target_version"] == AGENT_TARGET_DEFAULT
    )


def test_service_actor_names_cannot_be_logins(client):
    for name in ("monitor", "System", "backup-service"):
        r = client.post(
            "/api/v1/users",
            json={"username": name, "name": "Impostor", "password": "Impostor-Password-123!", "role": "admin"},
        )
        assert r.status_code == 422, r.text


def test_operational_report_and_csv_exports(client):
    dept = department()
    i, h, _ = make_agent(client, dept)
    p = publish(client, channel="usb", condition="any", department=dept)
    client.post(
        "/api/v1/agents/heartbeat",
        headers=h,
        json={"agent_version": "0.0.1", "policy_state": {p["id"]: {"version": 1, "status": "failed"}}},
    )
    send(client, h, "usb.volume_connected", {"serial": "REP"})
    incident = next(x for x in client.get("/api/v1/incidents").json() if x["policy_id"] == p["id"])
    client.post(
        "/api/v1/incidents/" + incident["id"] + "/actions",
        json={"status": "closed", "comment": "done", "resolution": '=HYPERLINK("x")', "assignee": "Петров"},
    )
    report = client.get("/api/v1/reports/operational", params={"days": 7}).json()
    host = client.get("/api/v1/endpoints/" + i["endpoint_id"]).json()["hostname"]
    assert any(o["hostname"] == host and o["agent_version"] == "0.0.1" for o in report["outdated"])
    assert any(e["hostname"] == host and e["reported_status"] == "failed" for e in report["policy_errors"])
    row = next(a for a in report["policy_application"] if a["policy"] == p["name"])
    assert row["targeted"] == 1 and row["confirmed"] == 0
    result = next(r for r in report["investigations"]["results"] if r["number"] == incident["number"])
    assert (
        result["assignee"] == "Петров"
        and result["hours_to_close"] >= 0
        and report["investigations"]["by_status"]["closed"] >= 1
    )
    assert any(a["actor"] == "admin" for a in report["admin_actions"])
    with Session() as db:
        db.get(Endpoint, i["endpoint_id"]).last_seen = (datetime.now(timezone.utc) - timedelta(hours=3)).isoformat()
        db.commit()
    assert any(o["hostname"] == host for o in client.get("/api/v1/reports/operational").json()["offline"])
    csv_incidents = client.get("/api/v1/reports/incidents.csv", params={"status": "closed"})
    assert (
        csv_incidents.status_code == 200
        and incident["number"] in csv_incidents.text
        and "'=HYPERLINK" in csv_incidents.text
    )
    csv_endpoints = client.get("/api/v1/reports/endpoints.csv")
    assert csv_endpoints.status_code == 200 and host in csv_endpoints.text
    exported = [
        a
        for a in client.get("/api/v1/audit-log", params={"q": "report.exported"}).json()
        if a["target"] in ("incidents.csv", "endpoints.csv")
    ]
    assert {a["target"] for a in exported} == {"incidents.csv", "endpoints.csv"}


# ---------- 0.5.0: removable-media writes, full removable-storage ban, update state, e-mail warnings ----------


def test_removable_write_rules_use_server_trust(client):
    dept = department()
    i, h, _ = make_agent(client, dept)
    trusted_serial, unknown_serial = "RW-OK-" + uuid4().hex, "RW-NO-" + uuid4().hex
    client.post(
        "/api/v1/trusted-devices",
        json={
            "serial": trusted_serial,
            "name": "Approved stick",
            "reason": "Removable write test",
            "expires_at": future(),
            "department": dept,
        },
    )
    any_removable = publish(client, channel="file", condition="any", location="removable", department=dept)
    untrusted_only = publish(
        client,
        channel="file",
        condition="classifier",
        value="confidential_marker",
        inspect_content=True,
        location="untrusted_removable",
        department=dept,
        severity="high",
        mode="audit",
    )

    def matched(event_id):
        return {m["id"] for m in stored(client, i["endpoint_id"], event_id)["matches"]}

    marker = [{"id": "confidential_marker", "count": 2}]
    plain, _ = send(client, h, "file.created", {"path": "C:\\docs\\a.docx", "trusted": False})
    on_trusted, _ = send(
        client,
        h,
        "file.removable_write",
        {"path": "E:\\a.docx", "removable": True, "serial": trusted_serial, "trusted": False},
    )
    classified_trusted, _ = send(
        client,
        h,
        "file.inspected",
        {
            "path": "E:\\a.docx",
            "removable": True,
            "serial": trusted_serial,
            "inspection_status": "inspected",
            "classifications": marker,
        },
    )
    classified_unknown, _ = send(
        client,
        h,
        "file.inspected",
        {
            "path": "F:\\a.docx",
            "removable": True,
            "serial": unknown_serial,
            "trusted": True,
            "inspection_status": "inspected",
            "classifications": marker,
        },
    )
    classified_no_serial, _ = send(
        client,
        h,
        "file.inspected",
        {"path": "G:\\a.docx", "removable": True, "inspection_status": "inspected", "classifications": marker},
    )
    assert matched(plain) == set() and "trusted" not in stored(client, i["endpoint_id"], plain)["details"]
    assert (
        matched(on_trusted) == {any_removable["id"]}
        and stored(client, i["endpoint_id"], on_trusted)["details"]["trusted"] is True
    )
    assert matched(classified_trusted) == {any_removable["id"]}
    assert matched(classified_unknown) == {any_removable["id"], untrusted_only["id"]}
    assert (
        stored(client, i["endpoint_id"], classified_unknown)["details"]["trusted"] is False
    )  # the agent's own claim is ignored
    assert (
        untrusted_only["id"] in matched(classified_no_serial)
        and stored(client, i["endpoint_id"], classified_no_serial)["details"]["trust_basis"] == "no_serial"
    )
    assert (
        client.post(
            "/api/v1/policies",
            json={"name": "Wrong channel", "channel": "usb", "condition": "any", "location": "removable"},
        ).status_code
        == 422
    )


def test_full_removable_ban_needs_its_own_protocol(client):
    dept = department()
    i, h, _ = make_agent(client, dept)
    p0 = publish(client, channel="usb", condition="any", department=dept)
    send(client, h, "usb.volume_connected", {"serial": "LAB-" + uuid4().hex})
    incident = next(x for x in client.get("/api/v1/incidents").json() if x["policy_id"] == p0["id"])
    evidence = client.post(
        "/api/v1/incidents/" + incident["id"] + "/evidence",
        files={"file": ("lab.txt", b"SYNTHETIC FIXTURE: admission rules only")},
    ).json()["id"]
    with Session() as db:
        endpoint = db.get(Endpoint, i["endpoint_id"])
        endpoint.os = "Windows TEST"
        endpoint.capabilities = ["usb.policy"]
        db.commit()
    protocol = {
        "endpoint_id": i["endpoint_id"],
        "evidence_id": evidence,
        "expires_at": future(),
        "notes": "Synthetic fixture verifies admission rules only; no hardware tested",
        "confirmation": "PHYSICAL_WRITE_DENIED_AND_ROLLBACK_TESTED",
    }
    assert client.post("/api/v1/enforcement-tests", json=protocol).status_code == 201  # default mechanism: deny_write
    assert client.post("/api/v1/enforcement-tests", json=protocol | {"mechanism": "other"}).status_code == 422
    p = make_policy(
        client, mode="block", condition="any", usb_action="deny_all", endpoint_ids=[i["endpoint_id"]], department=dept
    )
    r = client.post("/api/v1/policies/" + p["id"] + "/status", json={"status": "active"})
    assert r.status_code == 422 and "именно этим механизмом" in r.json()["detail"]
    assert (
        client.post(
            "/api/v1/enforcement-tests", json=protocol | {"mechanism": "windows.removable_storage.deny_all"}
        ).status_code
        == 201
    )
    assert (
        client.post(
            "/api/v1/policies/" + p["id"] + "/review",
            json={"version": 1, "comment": "Verified only the synthetic admission fixture"},
        ).status_code
        == 200
    )
    assert client.post("/api/v1/policies/" + p["id"] + "/status", json={"status": "active"}).status_code == 200
    delivered = next(x for x in client.get("/api/v1/agents/policy", headers=h).json()["policies"] if x["id"] == p["id"])
    assert delivered["usb_action"] == "deny_all" and delivered["mode"] == "block"

    endpoint_id = i["endpoint_id"]
    detail = "/api/v1/endpoints/" + endpoint_id
    test_url = "/api/v1/enforcement-tests"
    mechanism = "windows.removable_storage.deny_all"

    def heartbeat(status, capability=True, version="0.1.0", receipt_version=1):
        response = client.post("/api/v1/agents/heartbeat", headers=h, json={
            "agent_version": version,
            "capabilities": ["usb.audit"] + (["usb.policy"] if capability else []),
            "policy_state": {p["id"]: {"version": receipt_version, "status": status}},
        })
        assert response.status_code == 200, response.text

    def check(protocol_state, delivery_state, reachable, confirmed):
        endpoint = client.get(detail).json()
        assert endpoint["agent_reachable"] is reachable
        row = next(item for item in endpoint["policies"] if item["id"] == p["id"])
        assert row["delivery_state"] == delivery_state
        attestation = next(item for item in client.get(test_url).json() if item["endpoint_id"] == endpoint_id and item["mechanism"] == mechanism)
        assert attestation["state"] == protocol_state
        report = client.get("/api/v1/reports/operational", params={"department": dept}).json()
        receipt = next(item for item in report["policy_application"] if item["policy_id"] == p["id"])
        assert receipt["targeted"] == 1 and receipt["confirmed"] == confirmed and receipt["configuration_only"]
        errors = [item for item in report["policy_errors"] if item["policy_id"] == p["id"]]
        assert [item["delivery_state"] for item in errors] == ([delivery_state] if reachable and not confirmed else [])

    heartbeat("configured_pending_test")
    check("current_protocol", "configured_pending_test", True, 1)
    heartbeat("configured_pending_test", receipt_version=2)
    check("current_protocol", "version_mismatch", True, 0)
    heartbeat("blocked")
    check("current_protocol", "unexpected_receipt", True, 0)
    heartbeat("configured_pending_test", capability=False)
    check("usb_capability_unreported", "usb_capability_unreported", True, 0)
    heartbeat("unsupported", capability=False)
    check("usb_capability_unreported", "unsupported", True, 0)
    heartbeat("configured_pending_test", version="0.1.1")
    check("environment_changed", "configured_pending_test", True, 1)

    heartbeat("configured_pending_test")
    send(client, h, "agent.stop_authorized", {"purpose": "stop", "by": "password"})
    check("agent_unavailable", "agent_unavailable", False, 0)
    assert client.post(test_url, json=protocol).status_code == 422
    assert client.get(detail).json()["policy_state"][p["id"]]["status"] == "configured_pending_test"
    heartbeat("configured_pending_test")
    check("current_protocol", "configured_pending_test", True, 1)
    with Session() as db:
        db.get(Endpoint, endpoint_id).last_seen = (datetime.now(timezone.utc) - timedelta(days=2)).isoformat()
        db.commit()
    check("agent_unavailable", "agent_unavailable", False, 0)


def test_agent_update_report_is_kept_per_device(client):
    dept = department()
    i, h, _ = make_agent(client, dept)
    assert client.get("/api/v1/endpoints/" + i["endpoint_id"]).json()["update_state"] is None
    assert (
        client.post(
            "/api/v1/agents/update-status",
            headers=h,
            json={"version": "0.3.0", "status": "verified", "message": "staged"},
        ).status_code
        == 200
    )
    state = client.get("/api/v1/endpoints/" + i["endpoint_id"]).json()["update_state"]
    assert state["version"] == "0.3.0" and state["status"] == "verified" and state["at"]


def test_incident_warning_is_mailed_without_sensitive_details(client, monkeypatch):
    import email, email.policy, socketserver, threading
    from app import notifier

    class Handler(socketserver.StreamRequestHandler):
        """Minimal SMTP conversation without STARTTLS or AUTH; stores each DATA payload."""

        def handle(self):
            self.wfile.write(b"220 fake ESMTP\r\n")
            body = None
            for line in self.rfile:
                if body is not None:
                    if line == b".\r\n":
                        self.server.messages.append(b"".join(body))
                        body = None
                        self.wfile.write(b"250 stored\r\n")
                    else:
                        body.append(line)
                elif line[:4].upper() == b"DATA":
                    body = []
                    self.wfile.write(b"354 go ahead\r\n")
                elif line[:4].upper() == b"QUIT":
                    self.wfile.write(b"221 bye\r\n")
                    break
                else:
                    self.wfile.write(b"250 ok\r\n")

    server = socketserver.ThreadingTCPServer(("127.0.0.1", 0), Handler)
    server.messages = []
    server.daemon_threads = True
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        settings = {
            "DLP_SMTP_HOST": "127.0.0.1",
            "DLP_SMTP_PORT": str(server.server_address[1]),
            "DLP_SMTP_FROM": "dlp@university.example",
            "DLP_SMTP_TO": "soc@university.example, duty@university.example",
            "DLP_SMTP_STARTTLS": "false",
            "DLP_SMTP_MIN_SEVERITY": "high",
        }
        for key, value in settings.items():
            monkeypatch.setenv(key, value)
        # The plain warning, without the official act (which replaces it when it is on: test_incident_documents.py).
        documents = client.get("/api/v1/settings/incident-documents").json()
        assert client.put("/api/v1/settings/incident-documents", json=documents | {"enabled": False}).status_code == 200
        dept = department()
        i, h, _ = make_agent(client, dept)
        loud = publish(client, channel="usb", condition="any", department=dept, severity="high")
        secret_serial = "SECRET-SERIAL-" + uuid4().hex
        send(client, h, "usb.volume_connected", {"serial": secret_serial, "path": "E:\\"})
        assert notifier.wait_idle() and len(server.messages) == 1
        message = email.message_from_bytes(server.messages[0], policy=email.policy.default)
        incident = next(x for x in client.get("/api/v1/incidents").json() if x["policy_id"] == loud["id"])
        text = message.get_content()
        assert (
            incident["number"] in message["Subject"]
            and message["To"] == "soc@university.example, duty@university.example"
        )
        assert (
            incident["hostname"] in text
            and dept in text
            and "не подтверждает утечку" in text
            and secret_serial not in text
        )
        send(client, h, "usb.volume_connected", {"serial": secret_serial})  # same open incident: no second letter
        quiet = department()
        _, hq, _ = make_agent(client, quiet)
        publish(
            client, channel="usb", condition="any", department=quiet, severity="high", mode="audit"
        )  # Audit never warns
        send(client, hq, "usb.volume_connected", {"serial": "Q"})
        minor = department()
        _, hm, _ = make_agent(client, minor)
        publish(client, channel="usb", condition="any", department=minor, severity="medium")  # below the threshold
        send(client, hm, "usb.volume_connected", {"serial": "M"})
        assert notifier.wait_idle() and len(server.messages) == 1
        status = client.get("/api/v1/operations/status").json()["mail"]
        assert (
            status["enabled"] is True
            and status["sent"] >= 1
            and status["recipients"] == 2
            and status["minimum_severity"] == "high"
        )
        monkeypatch.setenv("DLP_SMTP_PORT", "1")  # unreachable server: intake still succeeds, the failure is recorded
        other = department()
        _, ho, _ = make_agent(client, other)
        publish(client, channel="usb", condition="any", department=other, severity="high")
        failed_before = notifier.status()["failed"]
        send(client, ho, "usb.volume_connected", {"serial": "X"})
        assert (
            notifier.wait_idle(25)
            and notifier.status()["failed"] == failed_before + 1
            and notifier.status()["last_error"]
        )
    finally:
        client.put("/api/v1/settings/incident-documents", json=documents)
        server.shutdown()
        server.server_close()
    monkeypatch.delenv("DLP_SMTP_HOST")
    assert client.get("/api/v1/operations/status").json()["mail"]["enabled"] is False
