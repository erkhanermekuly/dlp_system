"""Rules limited to groups of the directory (ТЗ 2.1, PL-02): the agent tells, with every heartbeat, the groups of the
person at the computer (read from the token of the session); a rule with groups applies only while such a person
works there — on the agent and when the server judges the events."""
from datetime import datetime, timezone
from uuid import uuid4

from test_system import client, make_agent, make_policy  # noqa: F401


def at_desk(c, username, groups=None):
    identity, headers, _ = make_agent(c)
    body = {"username": username, "agent_version": "0.10.0"}
    if groups is not None:
        body["user_groups"] = groups
    assert c.post("/api/v1/agents/heartbeat", headers=headers, json=body).status_code == 200
    return identity, headers


def delivered(c, headers):
    return {p["id"] for p in c.get("/api/v1/agents/policy", headers=headers).json()["policies"]}


def test_a_rule_with_groups_applies_only_to_people_of_those_groups(client):
    accountant, accountant_headers = at_desk(client, "KAZTBU\\ivanova", ["KAZTBU\\Domain Users", "KAZTBU\\Бухгалтерия"])
    dean, dean_headers = at_desk(client, "KAZTBU\\petrov", ["KAZTBU\\Деканат"])
    _, old_headers = at_desk(client, "KAZTBU\\sidorov")  # an agent that does not tell the groups
    assert client.get("/api/v1/endpoints/" + accountant["endpoint_id"]).json()["user_groups"] == ["KAZTBU\\Domain Users", "KAZTBU\\Бухгалтерия"]

    r = client.post("/api/v1/policies", json={"name": "Группы " + uuid4().hex[:4], "channel": "usb", "condition": "any", "mode": "alert",
                                              "department": "Бухгалтерия", "ad_groups": ["g" + str(n) for n in range(51)]})
    assert r.status_code == 422, r.text
    accounting = make_policy(client, name="Носители бухгалтерии " + uuid4().hex[:4], condition="any", ad_groups=["Бухгалтерия", " бухгалтерия "])
    assert accounting["ad_groups"] == ["Бухгалтерия"]  # trimmed, a repeat in another case dropped
    deans = make_policy(client, name="Носители деканата " + uuid4().hex[:4], condition="any", ad_groups=["kaztbu\\деканат"])
    everyone = make_policy(client, name="Носители всех " + uuid4().hex[:4], condition="any")
    for policy in (accounting, deans, everyone):
        assert client.post("/api/v1/policies/" + policy["id"] + "/status", json={"status": "active"}).status_code == 200

    assert {accounting["id"], everyone["id"]} <= delivered(client, accountant_headers) and deans["id"] not in delivered(client, accountant_headers)
    assert {deans["id"], everyone["id"]} <= delivered(client, dean_headers) and accounting["id"] not in delivered(client, dean_headers)
    assert everyone["id"] in delivered(client, old_headers) and not {accounting["id"], deans["id"]} & delivered(client, old_headers)

    # The server judges the events by the same scope.
    def matched(headers, endpoint_id):
        event = {"event_id": str(uuid4()), "event_type": "usb.volume_connected", "occurred_at": datetime.now(timezone.utc).isoformat(),
                 "details": {"serial": "SN-" + uuid4().hex[:8], "trusted": False}}
        assert client.post("/api/v1/agents/events:batch", headers=headers, json={"events": [event]}).status_code == 200
        found = client.get("/api/v1/events", params={"endpoint_id": endpoint_id, "q": ""}).json()
        items = found["items"] if isinstance(found, dict) else found
        return {m["id"] for e in items if e["details"].get("serial") == event["details"]["serial"] for m in e["matches"]}

    assert {accounting["id"], everyone["id"]} <= matched(accountant_headers, accountant["endpoint_id"])
    assert accounting["id"] not in matched(dean_headers, dean["endpoint_id"])
    # Another person sits down at the computer of the accountant: the rule of the accounting stops applying there.
    assert client.post("/api/v1/agents/heartbeat", headers=accountant_headers, json={"username": "KAZTBU\\student", "user_groups": ["KAZTBU\\Студенты"]}).status_code == 200
    assert accounting["id"] not in delivered(client, accountant_headers)
