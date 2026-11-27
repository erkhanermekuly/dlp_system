"""The quarantine of the agents (US-05) as the security officer sees it: a line per file taken off a medium, the decision
to give a file back — with a reason, in the audit log — its way to the agent with the policies, and what the agent
reports of it."""

from uuid import uuid4

from app.database import now
from test_removable_block import published
from test_system import audited, client, make_agent  # noqa: F401

CAPABLE = ["usb.audit", "file.audit", "file.quarantine", "file.quarantine.release"]


def taken(client, headers, policy, name, serial="QR-" + uuid4().hex[:6], status="quarantined", **extra):
    """The event of an agent about a file it took off a medium; returns the identifier of the file in quarantine."""
    quarantine_id = uuid4().hex
    details = {"path": "E:\\" + name, "operation": "created", "size": 2048, "sha256": uuid4().hex + uuid4().hex, "removable": True, "serial": serial,
               "inspection_status": "inspected", "classifications": [{"id": "kz_iin", "count": 2}], "enforcement_status": status,
               "enforcement_mechanism": "agent.removable.quarantine", "quarantine_id": quarantine_id,
               "blocked_by": [{"policy_id": policy["id"], "version": policy["version"]}]} | extra
    r = client.post("/api/v1/agents/events:batch", headers=headers,
                    json={"events": [{"event_id": str(uuid4()), "event_type": "file.inspected", "occurred_at": now(), "username": "KAZTBU\\student", "details": details}]})
    assert r.status_code == 200, r.text
    return quarantine_id


def answered(client, headers, request_id, quarantine_id, status="restored", reason=""):
    """The event of the agent about a decision it carried out."""
    details = {"request_id": request_id, "quarantine_id": quarantine_id, "path": "E:\\x", "enforcement_status": status, "enforcement_mechanism": "agent.removable.quarantine"}
    if reason:
        details["enforcement_reason"] = reason
    r = client.post("/api/v1/agents/events:batch", headers=headers,
                    json={"events": [{"event_id": str(uuid4()), "event_type": "file.quarantine_released", "occurred_at": now(), "details": details}]})
    assert r.status_code == 200, r.text


def quarantine(client, **params):
    r = client.get("/api/v1/quarantine", params=params)
    assert r.status_code == 200, r.text
    return r.json()


def releases(client, headers):
    return client.get("/api/v1/agents/policy", headers=headers).json().get("quarantine_releases", [])


def test_a_quarantined_file_is_listed_given_back_by_decision_and_the_agent_reports_it(client):
    department = "Карантин " + uuid4().hex[:6]
    identity, headers, _ = make_agent(client, department=department)
    assert client.post("/api/v1/agents/heartbeat", headers=headers, json={"username": "KAZTBU\\student", "capabilities": CAPABLE}).status_code == 200
    rule = published(client, name="ИИН на носителях " + uuid4().hex[:6], location="removable", department=department)
    endpoint = identity["endpoint_id"]
    try:
        first = taken(client, headers, rule, "список.xlsx")
        second = taken(client, headers, rule, "ведомость.docx")
        # The same file told twice (the write, then the content check) stays one line.
        r = client.post("/api/v1/agents/events:batch", headers=headers, json={"events": [{"event_id": str(uuid4()), "event_type": "file.removable_write", "occurred_at": now(),
                        "username": "KAZTBU\\student", "details": {"path": "E:\\список.xlsx", "removable": True, "enforcement_status": "quarantined", "quarantine_id": first}}]})
        assert r.status_code == 200, r.text

        found = quarantine(client, endpoint_id=endpoint)
        assert found["total"] == 2 and found["counts"] == {"kept": 2, "waiting": 0, "released": 0, "all": 2}
        item = next(i for i in found["items"] if i["id"] == first)
        assert item["path"] == "E:\\список.xlsx" and item["size"] == 2048 and len(item["sha256"]) == 64
        assert item["username"] == "KAZTBU\\student" and item["state"] == "held" and item["policies"] == rule["name"]
        assert item["department"] == department and item["serial"].startswith("QR-")
        assert item["can_release"] is True and item["agent_can_release"] is True
        assert quarantine(client, q="ведомость", endpoint_id=endpoint)["total"] == 1
        assert quarantine(client, view="waiting", endpoint_id=endpoint)["items"] == []
        assert client.get("/api/v1/quarantine", params={"view": "everything"}).status_code == 422
        assert releases(client, headers) == []

        # The decision needs a reason and is written into the audit log.
        assert client.post(f"/api/v1/quarantine/{first}/release", json={"reason": "ок"}).status_code == 422
        assert client.post(f"/api/v1/quarantine/{uuid4().hex}/release", json={"reason": "Ложное срабатывание"}).status_code == 404
        r = client.post(f"/api/v1/quarantine/{first}/release", json={"reason": "Ложное срабатывание: учебный пример, не персональные данные"})
        assert r.status_code == 200, r.text
        decided = r.json()
        assert decided["state"] == "release_requested" and decided["requested_by"] == "admin" and decided["can_release"] is False
        assert audited("quarantine.release_requested", first) == 1
        assert client.post(f"/api/v1/quarantine/{first}/release", json={"reason": "Ещё раз"}).status_code == 409
        # It travels to the agent with the policies, until the agent answers.
        asked = releases(client, headers)
        assert [(a["quarantine_id"], bool(a["id"])) for a in asked] == [(first, True)]
        assert quarantine(client, view="waiting", endpoint_id=endpoint)["total"] == 1

        answered(client, headers, asked[0]["id"], first)
        assert releases(client, headers) == []
        item = next(i for i in quarantine(client, view="all", endpoint_id=endpoint)["items"] if i["id"] == first)
        assert item["state"] == "released" and item["resolved_at"] and item["result"] == "" and item["can_release"] is False
        assert quarantine(client, endpoint_id=endpoint)["counts"] == {"kept": 1, "waiting": 0, "released": 1, "all": 2}
        assert audited("quarantine.released", first) == 1
        assert client.post(f"/api/v1/quarantine/{first}/release", json={"reason": "Повторно"}).status_code == 409
        # The answer told twice changes nothing.
        answered(client, headers, asked[0]["id"], first, status="failed", reason="gone")
        assert next(i for i in quarantine(client, view="all", endpoint_id=endpoint)["items"] if i["id"] == first)["state"] == "released"

        # The agent could not give the file back: it stays kept, the reason is shown, and the officer may ask again.
        r = client.post(f"/api/v1/quarantine/{second}/release", json={"reason": "Согласовано с руководителем подразделения"})
        assert r.status_code == 200, r.text
        asked = releases(client, headers)
        answered(client, headers, asked[0]["id"], second, status="failed", reason="medium_absent")
        item = next(i for i in quarantine(client, endpoint_id=endpoint)["items"] if i["id"] == second)
        assert item["state"] == "failed" and item["result"] == "medium_absent" and item["can_release"] is True
        assert audited("quarantine.release_failed", second) == 1
        # A decision is taken back while the agent has not carried it out.
        assert client.post(f"/api/v1/quarantine/{second}/cancel").status_code == 409
        assert client.post(f"/api/v1/quarantine/{second}/release", json={"reason": "Носитель вернули, повторяем"}).status_code == 200
        assert client.post(f"/api/v1/quarantine/{second}/cancel").status_code == 200
        assert releases(client, headers) == [] and audited("quarantine.release_cancelled", second) == 1
        assert next(i for i in quarantine(client, endpoint_id=endpoint)["items"] if i["id"] == second)["state"] == "held"

        # The files the agent removed when their retention ran out are no longer offered.
        r = client.post("/api/v1/agents/events:batch", headers=headers, json={"events": [{"event_id": str(uuid4()), "event_type": "agent.quarantine_purged",
                        "occurred_at": now(), "details": {"files": 1, "retention_days": 30}}]})
        assert r.status_code == 200, r.text
        assert quarantine(client, endpoint_id=endpoint)["counts"]["kept"] == 1, "a file kept for minutes is not past a retention of thirty days"
    finally:
        client.post("/api/v1/policies/" + rule["id"] + "/status", json={"status": "paused"})


def test_an_agent_that_cannot_give_files_back_is_not_asked_to(client):
    department = "Карантин " + uuid4().hex[:6]
    identity, headers, _ = make_agent(client, department=department)
    assert client.post("/api/v1/agents/heartbeat", headers=headers, json={"username": "KAZTBU\\student", "capabilities": ["usb.audit", "file.quarantine"]}).status_code == 200
    rule = published(client, name="Архивы на носителях " + uuid4().hex[:6], location="removable", condition="extension", value="zip", inspect_content=False,
                     department=department)
    try:
        kept = taken(client, headers, rule, "архив.zip")
        item = quarantine(client, endpoint_id=identity["endpoint_id"])["items"][0]
        assert item["id"] == kept and item["can_release"] is False and item["agent_can_release"] is False
        r = client.post(f"/api/v1/quarantine/{kept}/release", json={"reason": "Ложное срабатывание"})
        assert r.status_code == 409 and "обновите агент" in r.json()["detail"], r.text
        # An event that names no file of the quarantine, or is not about a file, adds nothing.
        for event_type, details in (("file.inspected", {"path": "E:\\a.txt", "enforcement_status": "audit"}),
                                    ("usb.observed", {"quarantine_id": uuid4().hex, "enforcement_status": "quarantined"})):
            assert client.post("/api/v1/agents/events:batch", headers=headers, json={"events": [{"event_id": str(uuid4()), "event_type": event_type,
                               "occurred_at": now(), "details": details}]}).status_code == 200
        assert quarantine(client, endpoint_id=identity["endpoint_id"])["total"] == 1
    finally:
        client.post("/api/v1/policies/" + rule["id"] + "/status", json={"status": "paused"})
