"""Block of a file on a removable medium (mechanism agent.removable.quarantine).

A file policy in the mode Block with the location «съёмный носитель» is carried out by the agent: the file that
matched is moved from the medium into the agent's quarantine. The server publishes such a rule, hands the agent the
list of trusted media it needs to decide on the spot, and records for every file what really happened.
"""

from uuid import uuid4

from test_enterprise import future
from test_system import client, make_agent, make_policy  # noqa: F401
from app.database import now


def block_policy(c, **changes):
    # The exception is there to make every rule of these tests a different rule: the same rule is not published twice.
    return make_policy(c, **({"name": "Блокировка ИИН на носителях " + uuid4().hex[:6], "channel": "file", "condition": "classifier", "value": "kz_iin",
                              "mode": "block", "location": "untrusted_removable", "inspect_content": True, "severity": "high",
                              "exceptions": ["never-" + uuid4().hex]} | changes))


def publish(c, p):
    return c.post("/api/v1/policies/" + p["id"] + "/status", json={"status": "active"})


def published(c, **changes):
    p = block_policy(c, **changes)
    r = c.post("/api/v1/policies/" + p["id"] + "/review", json={"version": p["version"], "comment": "Условие и область действия проверены"})
    assert r.status_code in (200, 201), r.text
    r = publish(c, p)
    assert r.status_code == 200, r.text
    return p


def inspected(serial, status, classifications, **more):
    details = {"path": "E:\\ведомость.pdf", "removable": True, "serial": serial, "transport": "usb", "inspection_status": "inspected",
               "classifications": classifications, "local_rule_matches": [], "rule_errors": [], "enforcement_status": status} | more
    return {"event_id": str(uuid4()), "event_type": "file.inspected", "occurred_at": now(), "details": details}


def stored(c, identity, event_id):
    return next(x for x in c.get("/api/v1/events?endpoint_id=" + identity["endpoint_id"]).json()["items"] if x["id"] == event_id)


def test_what_may_be_published(client):
    # Anywhere on the disk: there is nothing the agent could do about such a file.
    r = publish(client, block_policy(client, location="any"))
    assert r.status_code == 422 and "съёмных носителях" in r.json()["detail"], r.text
    # By content, without the permission to read content.
    r = publish(client, block_policy(client, condition="keyword", value="секретно", inspect_content=False, location="removable"))
    assert r.status_code == 422 and "содержим" in r.json()["detail"], r.text
    # A blocking rule is confirmed before it is published, like a critical one.
    p = block_policy(client)
    r = publish(client, p)
    assert r.status_code == 422 and "подтвердите" in r.json()["detail"], r.text
    assert client.post("/api/v1/policies/" + p["id"] + "/review", json={"version": p["version"], "comment": "Условие и область действия проверены"}).status_code in (200, 201)
    assert publish(client, p).status_code == 200
    # Without reading content: any file, or files of a kind.
    published(client, condition="extension", value="pdf, docx", inspect_content=False, location="removable", department="Отдел кадров " + uuid4().hex[:4])
    # The check of a rule in the console says what the rule would do.
    config = {k: p[k] for k in ("name", "channel", "condition", "value", "mode", "location", "inspect_content", "severity", "department", "exceptions")}
    r = client.post("/api/v1/policies/test", json={"policy": config, "event_type": "file.test",
                                                   "details": {"removable": True, "trusted": False, "classifications": [{"id": "kz_iin", "count": 1}]}})
    assert r.status_code == 200, r.text
    assert r.json()["matched"] is True and r.json()["enforcement_status"] == "quarantine", r.text


def test_the_agent_gets_the_rule_and_the_trusted_media(client):
    identity, headers, _ = make_agent(client)
    serial = "TRUSTED-" + uuid4().hex[:8]
    r = client.post("/api/v1/trusted-devices", json={"serial": serial, "name": "Служебный носитель", "reason": "Synthetic fixture", "expires_at": future(), "department": "Бухгалтерия"})
    assert r.status_code == 201, r.text
    elsewhere = "ELSEWHERE-" + uuid4().hex[:8]
    r = client.post("/api/v1/trusted-devices", json={"serial": elsewhere, "name": "Носитель другого отдела", "reason": "Synthetic fixture", "expires_at": future(), "department": "Отдел кадров"})
    assert r.status_code == 201, r.text
    p = published(client)
    audit = make_policy(client, channel="file", condition="any", mode="audit", location="removable")
    assert publish(client, audit).status_code == 200

    policies = {x["id"]: x for x in client.get("/api/v1/agents/policy", headers=headers).json()["policies"]}
    mine = policies[p["id"]]
    assert mine["mode"] == "block" and mine["location"] == "untrusted_removable" and mine["inspect_content"] is True
    assert serial in mine["trusted_serials"] and elsewhere not in mine["trusted_serials"]  # only what is trusted for this device
    assert "trusted_serials" not in policies[audit["id"]]

    # The agent says it can do it, and that the rule is in force as a quarantine: the device needs no attention.
    r = client.post("/api/v1/agents/heartbeat", headers=headers, json={
        "username": "LAB\\user", "agent_version": "0.6.0", "capabilities": ["file.audit", "removable.write.audit", "file.quarantine"],
        "policy_state": {p["id"]: {"version": p["version"], "status": "quarantine"}}})
    assert r.status_code == 200, r.text
    endpoint = client.get("/api/v1/endpoints/" + identity["endpoint_id"]).json()
    assert "file.quarantine" in endpoint["capabilities"] and endpoint["status"] == "active", endpoint


def test_what_happened_to_the_file_is_recorded_as_it_was(client):
    identity, headers, _ = make_agent(client)
    p = published(client)
    stick = "STICK-" + uuid4().hex[:8]
    iin = [{"id": "kz_iin", "count": 1}]

    taken = inspected(stick, "quarantined", iin, enforcement_mechanism="agent.removable.quarantine", quarantine_id=uuid4().hex, sha256="0" * 64,
                      blocked_by=[{"policy_id": p["id"], "version": p["version"]}])
    stayed = inspected(stick, "failed", iin, enforcement_mechanism="agent.removable.quarantine", enforcement_reason="file_in_use")
    claimed = inspected(stick, "quarantined", [])  # says "quarantined", but no blocking rule of this device matches
    r = client.post("/api/v1/agents/events:batch", headers=headers, json={"events": [taken, stayed, claimed]})
    assert r.status_code == 200, r.text

    row = stored(client, identity, taken["event_id"])
    assert row["outcome"] == "blocked" and row["severity"] == "high", row
    assert [m["mode"] for m in row["matches"] if m["id"] == p["id"]] == ["block"]
    assert row["details"]["trusted"] is False and row["details"]["quarantine_id"] == taken["details"]["quarantine_id"]
    assert stored(client, identity, stayed["event_id"])["outcome"] == "failed"
    assert stored(client, identity, claimed["event_id"])["outcome"] == "unverified"
    incidents = [x for x in client.get("/api/v1/incidents").json() if x["policy_id"] == p["id"] and x["endpoint_id"] == identity["endpoint_id"]]
    assert len(incidents) == 1, incidents

    # On a trusted medium the rule does not apply: a file there is only observed.
    trusted = "TRUSTED-" + uuid4().hex[:8]
    assert client.post("/api/v1/trusted-devices", json={"serial": trusted, "name": "Служебный", "reason": "Synthetic fixture", "expires_at": future(), "department": "Бухгалтерия"}).status_code == 201
    allowed = inspected(trusted, "audit", iin)
    assert client.post("/api/v1/agents/events:batch", headers=headers, json={"events": [allowed]}).status_code == 200
    row = stored(client, identity, allowed["event_id"])
    assert row["outcome"] == "audit" and not [m for m in row["matches"] if m["id"] == p["id"]], row
