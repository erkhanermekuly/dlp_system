"""Screenshots (the channel «screen»): a screenshot with personal data, a card or a bank account on it is taken away by
the agent; the server counts that a block only when a published rule of the computer for screenshots asked for it,
opens the incident and keeps the text out."""

from datetime import datetime, timezone
from uuid import uuid4

from test_system import client, make_agent, make_policy  # noqa: F401


def publish(c, **fields):
    policy = make_policy(c, **fields)
    if fields.get("mode") == "block":
        r = c.post(f"/api/v1/policies/{policy['id']}/review", json={"version": policy["version"], "comment": "Условие и область действия проверены"})
        assert r.status_code in (200, 201), r.text
    r = c.post(f"/api/v1/policies/{policy['id']}/status", json={"status": "active"})
    assert r.status_code == 200, r.text
    return policy


def shot(c, headers, policy, blocked=True, how="clipboard"):
    event = {"event_id": str(uuid4()), "event_type": "screen.capture", "occurred_at": datetime.now(timezone.utc).isoformat(), "username": "KAZTBU\\aigerim",
             "details": {"filename": "снимок экрана", "how": how, "program": "SnippingTool.exe", "size": 182044, "inspection_status": "inspected",
                         "classifications": [{"id": "kz_iin", "count": 3}], "local_rule_matches": [], "text": "ИИН 900515300018",
                         "enforcement_status": "blocked" if blocked else "audit", "enforcement_mechanism": "agent.screen",
                         "blocked_by": [{"policy_id": policy["id"], "version": policy["version"]}] if blocked else [], "reference": "DLP-1A2B3C4D"}}
    r = c.post("/api/v1/agents/events:batch", headers=headers, json={"events": [event]})
    assert r.status_code == 200, r.text
    return event["event_id"]


def test_a_screenshot_with_an_iin_taken_away_by_the_agent_is_a_block_and_an_incident(client):
    department = "Снимки-" + uuid4().hex[:6]
    identity, headers, _ = make_agent(client, department)
    policy = publish(client, name="ИИН на снимках экрана " + department, channel="screen", condition="classifier", value="kz_iin", mode="block",
                     severity="high", department=department, inspect_content=True)
    answer = client.get("/api/v1/agents/policy", headers=headers).json()
    assert any(p["id"] == policy["id"] and p["channel"] == "screen" for p in answer["policies"])
    event_id = shot(client, headers, policy)
    events = client.get("/api/v1/events", params={"endpoint_id": identity["endpoint_id"]}).json()["items"]
    event = next(e for e in events if e["id"] == event_id)
    assert event["outcome"] == "blocked" and event["details"]["program"] == "SnippingTool.exe", event
    assert "900515300018" not in str(event) and "text" not in event["details"]
    overview = client.get("/api/v1/reports/summary", params={"department": department})
    assert overview.status_code == 200, overview.text
    assert overview.json()["channels"].get("screen") == 1
    incident = next(i for i in client.get("/api/v1/incidents").json() if i["policy_id"] == policy["id"])
    assert incident["severity"] == "high"
    # The agent says how it keeps the rule; the server reads it as carried out.
    beat = client.post("/api/v1/agents/heartbeat", headers=headers, json={"capabilities": ["clipboard.ai", "screen.capture"],
                                                                          "policy_state": {policy["id"]: {"version": policy["version"], "status": "screen"}}})
    assert beat.status_code == 200, beat.text
    assert "screen.capture" in client.get("/api/v1/endpoints/" + identity["endpoint_id"]).json()["capabilities"]
    client.post(f"/api/v1/policies/{policy['id']}/status", json={"status": "archived"})


def test_an_agent_alone_does_not_make_a_screenshot_a_block(client):
    department = "Снимки-" + uuid4().hex[:6]
    identity, headers, _ = make_agent(client, department)
    audit = publish(client, name="Снимки с ИИН: учёт " + department, channel="screen", condition="classifier", value="kz_iin", mode="audit",
                    severity="medium", department=department, inspect_content=True)
    event_id = shot(client, headers, audit)
    event = next(e for e in client.get("/api/v1/events", params={"endpoint_id": identity["endpoint_id"]}).json()["items"] if e["id"] == event_id)
    assert event["outcome"] == "unverified", event
    client.post(f"/api/v1/policies/{audit['id']}/status", json={"status": "archived"})


def test_a_rule_for_screenshots_takes_what_a_screenshot_can_be_checked_by(client):
    for condition, value in (("extension", "png"), ("untrusted", ""), ("uninspected", "encrypted")):
        body = {"name": "Снимки " + uuid4().hex[:6], "channel": "screen", "condition": condition, "value": value, "mode": "block", "severity": "high",
                "department": "", "inspect_content": True}
        assert client.post("/api/v1/policies", json=body).status_code == 422, condition
    # «Any screenshot»: no screenshots at all on the computers of the rule.
    body = {"name": "Без снимков экрана " + uuid4().hex[:6], "channel": "screen", "condition": "any", "value": "", "mode": "block", "severity": "medium",
            "department": "Нет-такого-" + uuid4().hex[:6], "inspect_content": False}
    r = client.post("/api/v1/policies", json=body)
    assert r.status_code == 201, r.text
    client.post(f"/api/v1/policies/{r.json()['id']}/status", json={"status": "archived"})


def test_the_ready_made_rules_cover_personal_data_cards_and_accounts_on_screenshots(client):
    templates = {t["key"]: t for t in client.get("/api/v1/policy-templates").json()}
    for key, classifier in (("screen_iin_block", "kz_iin"), ("screen_id_document_block", "kz_id_document"), ("screen_card_block", "payment_card"),
                            ("screen_iban_block", "iban_kz"), ("screen_credentials_block", "credentials")):
        policy = templates[key]["policy"]
        assert (policy["channel"], policy["mode"], policy["condition"], policy["value"], templates[key]["optional"]) == ("screen", "block", "classifier", classifier, False), key
    tools = templates["app_screenshot_tools_block"]["policy"]
    assert tools["channel"] == "app" and tools["mode"] == "block" and "lightshot.exe" in tools["value"] and "snippingtool.exe" not in tools["value"]
