"""A Windows agent reports whether it was able to remove a sensitive browser download."""

from uuid import uuid4

from app.database import now
from test_screenshots import publish
from test_system import client, make_agent  # noqa: F401


def send(c, headers, rule, event_type="file.download", **changes):
    event_id = str(uuid4())
    details = {
        "filename": "Проверка.txt",
        "path": r"C:\Users\Test\Downloads\Проверка.txt",
        "inspection_status": "inspected",
        "detected_format": "text",
        "classifications": [{"id": "kz_iin", "count": 2}],
        "enforcement_status": "quarantined",
        "enforcement_mechanism": "agent.download",
        "quarantine_id": uuid4().hex,
        "sha256": uuid4().hex + uuid4().hex,
        "blocked_by": [{"policy_id": rule["id"], "version": rule["version"]}],
        "reference": "DLP-" + uuid4().hex[:8].upper(),
        "text": "Синтетическое содержимое",
        "source_url": "https://example.invalid/document?secret=private-token",
    } | changes
    if event_type != "file.download":
        details = {"filename": details["filename"], "classifications": details["classifications"]}
    response = c.post("/api/v1/agents/events:batch", headers=headers, json={"events": [{
        "event_id": event_id, "event_type": event_type, "occurred_at": now(), "username": "TEST\\download", "details": details,
    }]})
    assert response.status_code == 200, response.text
    return event_id, details["quarantine_id"] if "quarantine_id" in details else None, response.json()


def test_a_download_has_its_own_policy_confirmed_outcome_and_notification(client):
    department = "Загрузки " + uuid4().hex[:8]
    identity, headers, _ = make_agent(client, department=department)
    endpoint = identity["endpoint_id"]
    rule = publish(client, name="Проверка ИИН " + department, channel="download", condition="classifier", value="kz_iin",
                   mode="block", department=department, inspect_content=True, notify_user=True)

    def beat(version, capabilities):
        response = client.post("/api/v1/agents/heartbeat", headers=headers, json={"agent_version": version, "capabilities": capabilities,
                               "policy_state": {rule["id"]: {"version": rule["version"], "status": "download"}}})
        assert response.status_code == 200, response.text

    try:
        beat("0.9.16", ["file.download"])
        old, _, _ = send(client, headers, rule)
        beat("0.9.17", ["file.download", "file.quarantine.release"])
        confirmed, quarantine_id, answer = send(client, headers, rule)
        assert answer["notices"] == [], "the agent already tells the user in the Windows session"
        wrong, _, _ = send(client, headers, rule, enforcement_mechanism="agent.cloud.quarantine")
        failed, _, _ = send(client, headers, rule, enforcement_status="failed", enforcement_reason="file_in_use", quarantine_id="")
        incomplete, _, _ = send(client, headers, rule, quarantine_id="")
        clean, _, _ = send(client, headers, rule, classifications=[], enforcement_status="audit", quarantine_id="")
        local, _, _ = send(client, headers, rule, event_type="file.inspected")

        downloads = client.get("/api/v1/events", params={"endpoint_id": endpoint, "channel": "download"})
        assert downloads.status_code == 200, downloads.text
        events = {item["id"]: item for item in downloads.json()["items"]}
        assert {key: event["outcome"] for key, event in events.items()} == {
            old: "unverified", confirmed: "blocked", wrong: "unverified", failed: "failed", incomplete: "unverified", clean: "audit",
        }
        assert events[failed]["details"]["enforcement_reason"] == "file_in_use"
        assert "text" not in events[confirmed]["details"] and "source_url" not in events[confirmed]["details"]
        assert events[confirmed]["enforcement_status"] == "blocked" and events[confirmed]["details"]["detected_format"] == "text"
        assert events[wrong]["enforcement_status"] != "blocked" and events[clean]["enforcement_status"] == "allowed"
        reference = events[confirmed]["details"]["reference"]
        assert [item["id"] for item in client.get("/api/v1/events", params={"q": reference}).json()["items"]] == [confirmed]
        assert events[clean]["matches"] == []
        files = client.get("/api/v1/events", params={"endpoint_id": endpoint, "channel": "file"}).json()["items"]
        assert [(item["id"], item["matches"]) for item in files] == [(local, [])]

        rows = client.get("/api/v1/quarantine", params={"endpoint_id": endpoint}).json()["items"]
        assert len(rows) == 1 and rows[0]["id"] == quarantine_id
        assert rows[0]["download"] is True and rows[0]["can_release"] is False
        assert client.post(f"/api/v1/quarantine/{quarantine_id}/release", json={"reason": "Проверка возврата"}).status_code == 409
        incident = next(item for item in client.get("/api/v1/incidents").json() if item["policy_id"] == rule["id"])
        assert any(item["incident_id"] == incident["id"] for item in client.get("/api/v1/notifications").json())
        counts = client.get("/api/v1/reports/summary", params={"department": department}).json()["channels"]
        assert counts["download"] == 6 and counts["file"] == 1
    finally:
        client.post(f"/api/v1/policies/{rule['id']}/status", json={"status": "archived"})


def test_ready_download_rules_cover_required_protected_data(client):
    templates = {t["key"]: t for t in client.get("/api/v1/policy-templates").json()}
    for key, classifier in {
        "iin": "kz_iin", "iban": "iban_kz", "card": "payment_card", "id_document": "kz_id_document", "confidential": "confidential_marker",
    }.items():
        template = templates[f"download_{key}_block"]
        policy = template["policy"]
        assert (policy["channel"], policy["mode"], policy["condition"], policy["value"], template["optional"]) == (
            "download", "block", "classifier", classifier, False,
        )
