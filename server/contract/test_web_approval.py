"""ТЗ 2.1, PL-04 for the channel «web»: a rule in the mode «approval» holds a file or a text in the browser; the person
asks the security officer for it from the window that says so; the officer approves it for a time or rejects it; an
approval travels to the agent with the policies and the same content to the same site then passes."""

from datetime import datetime, timedelta, timezone
from uuid import uuid4

from app.database import now
from test_removable_block import block_policy, publish, stored
from test_system import audited, client, make_agent, make_policy  # noqa: F401

SITE = "web.whatsapp.com"


def holding_rule(client, department, **changes):
    rule = block_policy(client, **({"name": "ИИН в браузере: согласование " + uuid4().hex[:6], "channel": "web", "mode": "approval", "location": "any",
                                    "department": department} | changes))
    r = client.post("/api/v1/policies/" + rule["id"] + "/review", json={"version": rule["version"], "comment": "Условие и область действия проверены"})
    assert r.status_code in (200, 201), r.text
    assert publish(client, rule).status_code == 200
    return rule


def send(client, headers, *events):
    r = client.post("/api/v1/agents/events:batch", headers=headers, json={"events": list(events)})
    assert r.status_code == 200, r.text


def held(rule, sha256, **more):
    """The event of the agent about a file a rule holds in the browser."""
    details = {"filename": "список группы.xlsx", "domain": SITE, "how": "picker", "size": 4096, "sha256": sha256, "inspection_status": "inspected",
               "classifications": [{"id": "kz_iin", "count": 2}], "key_containers": [], "local_rule_matches": [], "reference": "DLP-0A1B2C3D",
               "enforcement_status": "approval_pending", "enforcement_mechanism": "browser.extension",
               "blocked_by": [{"policy_id": rule["id"], "version": rule["version"]}]} | more
    return {"event_id": str(uuid4()), "event_type": "web.upload", "occurred_at": now(), "username": "KAZTBU\\student", "details": details}


def asked(sha256, justification="Список нужен деканату до конца дня", **more):
    """The event of the agent about the person who asks for what was held."""
    details = {"kind": "file", "name": "список группы.xlsx", "domain": SITE, "how": "picker", "size": 4096, "sha256": sha256, "reference": "DLP-0A1B2C3D",
               "classifications": [{"id": "kz_iin", "count": 2}], "inspection_status": "inspected", "justification": justification} | more
    return {"event_id": str(uuid4()), "event_type": "web.approval_requested", "occurred_at": now(), "username": "KAZTBU\\student", "details": details}


def requests(client, **params):
    r = client.get("/api/v1/web-approvals", params=params)
    assert r.status_code == 200, r.text
    return r.json()


def test_a_held_file_is_asked_for_approved_for_a_time_and_passes(client):
    department = "Согласование " + uuid4().hex[:6]
    identity, headers, _ = make_agent(client, department=department)
    rule = holding_rule(client, department)
    try:
        mine = {p["id"]: p for p in client.get("/api/v1/agents/policy", headers=headers).json()["policies"]}
        assert mine[rule["id"]]["channel"] == "web" and mine[rule["id"]]["mode"] == "approval"
        # The agent confirms the rule as carried out by the browser extension, like a blocking one.
        r = client.post("/api/v1/agents/heartbeat", headers=headers, json={"username": "KAZTBU\\student", "capabilities": ["file.audit", "web.upload"],
                                                                         "policy_state": {rule["id"]: {"version": rule["version"], "status": "browser"}}})
        assert r.status_code == 200, r.text
        assert client.get("/api/v1/endpoints/" + identity["endpoint_id"]).json()["status"] == "active"

        sha256 = uuid4().hex + uuid4().hex
        waiting = held(rule, sha256)
        claimed = held(rule, uuid4().hex + uuid4().hex, classifications=[], blocked_by=[])  # «held» without a rule of this device that matches
        send(client, headers, waiting, claimed)
        row = stored(client, identity, waiting["event_id"])
        assert row["outcome"] == "held" and row["enforcement_status"] == "approval_pending", row
        assert stored(client, identity, claimed["event_id"])["outcome"] == "unverified"

        # Nothing is asked of the officer until the person asks.
        assert [i for i in requests(client, view="all", q=SITE)["items"] if i["endpoint_id"] == identity["endpoint_id"]] == []
        send(client, headers, asked(sha256))
        found = requests(client, q="список группы")
        mine = [item for item in found["items"] if item["endpoint_id"] == identity["endpoint_id"]]
        assert len(mine) == 1, found
        request = mine[0]
        assert request["status"] == "pending" and request["kind"] == "file" and request["name"] == "список группы.xlsx" and request["site"] == SITE
        assert request["sha256"] == sha256 and request["size"] == 4096 and request["username"] == "KAZTBU\\student" and request["department"] == department
        assert request["policies"] == rule["name"] and request["findings"] == "kz_iin: 2" and request["reference"] == "DLP-0A1B2C3D"
        assert request["justification"] == "Список нужен деканату до конца дня"
        assert audited("web.approval_requested", request["id"]) == 1
        assert client.get("/api/v1/web-approvals/attention").json()["pending"] >= 1
        # Asked again while the first request waits: the same request, with the latest words.
        send(client, headers, asked(sha256, justification="Очень нужно"))
        again = [item for item in requests(client, q="список группы")["items"] if item["endpoint_id"] == identity["endpoint_id"]]
        assert len(again) == 1 and again[0]["id"] == request["id"] and again[0]["justification"] == "Очень нужно"
        # An event that names no content adds nothing.
        send(client, headers, asked("not-a-hash"), asked(sha256, domain=""))
        assert len([i for i in requests(client, view="all", q=SITE)["items"] if i["endpoint_id"] == identity["endpoint_id"]]) == 1
        assert "web_approvals" not in client.get("/api/v1/agents/policy", headers=headers).json()

        # The decision needs a reason and a sensible term.
        url = f"/api/v1/web-approvals/{request['id']}/decision"
        assert client.post(url, json={"decision": "approved", "comment": ""}).status_code == 422
        assert client.post(url, json={"decision": "maybe", "comment": "Согласовано"}).status_code == 422
        assert client.post(url, json={"decision": "approved", "comment": "Согласовано", "hours": 100000}).status_code == 422
        assert client.post(f"/api/v1/web-approvals/{uuid4()}/decision", json={"decision": "approved", "comment": "Согласовано"}).status_code == 404
        r = client.post(url, json={"decision": "approved", "comment": "Согласовано с деканом, разовая отправка", "hours": 2})
        assert r.status_code == 200, r.text
        decided = r.json()
        until = datetime.fromisoformat(decided["valid_until"])
        assert decided["status"] == "approved" and decided["decided_by"] == "admin" and timedelta(minutes=110) < until - datetime.now(timezone.utc) < timedelta(minutes=130)
        assert audited("web.approval_approved", request["id"]) == 1
        assert client.post(url, json={"decision": "rejected", "comment": "Передумали"}).status_code == 409

        # The approval travels to the agent with the policies; the person hears of the decision from the agent.
        answer = client.get("/api/v1/agents/policy", headers=headers).json()
        assert answer["web_approvals"] == [{"id": request["id"], "sha256": sha256, "site": SITE, "valid_until": decided["valid_until"]}]
        assert [(d["id"], d["status"], d["name"]) for d in answer["web_approval_decisions"]] == [(request["id"], "approved", "список группы.xlsx")]
        # Another computer gets nothing of it.
        _, other, _ = make_agent(client, department=department)
        assert "web_approvals" not in client.get("/api/v1/agents/policy", headers=other).json()

        # The file passes under the approval: the event names it, and the request counts the use.
        passed = held(rule, sha256, enforcement_status="allowed", approval_id=request["id"])
        send(client, headers, passed, held(rule, sha256, enforcement_status="allowed", approval_id=request["id"]))
        assert stored(client, identity, passed["event_id"])["outcome"] == "audit"
        used = next(i for i in requests(client, view="approved", q="список группы")["items"] if i["id"] == request["id"])
        assert used["uses"] == 2 and used["used_at"]
        # While it is approved, a new request for the same content is not opened.
        send(client, headers, asked(sha256))
        assert len([i for i in requests(client, view="all", q=SITE)["items"] if i["endpoint_id"] == identity["endpoint_id"]]) == 1

        # The officer takes the approval back: the agent no longer gets it, and the person may ask again.
        assert client.post(f"/api/v1/web-approvals/{request['id']}/revoke").status_code == 200
        assert audited("web.approval_revoked", request["id"]) == 1
        assert client.post(f"/api/v1/web-approvals/{request['id']}/revoke").status_code == 409
        assert client.get("/api/v1/agents/policy", headers=headers).json().get("web_approvals", []) == []
        send(client, headers, asked(sha256, justification="Прошу ещё раз"))
        second = next(i for i in requests(client, q="список группы")["items"] if i["endpoint_id"] == identity["endpoint_id"])
        assert second["id"] != request["id"] and second["status"] == "pending"
        r = client.post(f"/api/v1/web-approvals/{second['id']}/decision", json={"decision": "rejected", "comment": "Персональные данные студентов во внешний мессенджер не передаются"})
        assert r.status_code == 200 and r.json()["status"] == "rejected" and r.json()["valid_until"] == "", r.text
        assert audited("web.approval_rejected", second["id"]) == 1
        answer = client.get("/api/v1/agents/policy", headers=headers).json()
        assert answer.get("web_approvals") == []
        told = {d["id"]: d for d in answer["web_approval_decisions"]}
        assert told[second["id"]]["status"] == "rejected" and "мессенджер" in told[second["id"]]["comment"]
        counts = requests(client, q=SITE)["counts"]
        assert counts["all"] >= 2 and counts["rejected"] >= 2
        assert client.get("/api/v1/web-approvals", params={"view": "everything"}).status_code == 422
    finally:
        client.post("/api/v1/policies/" + rule["id"] + "/status", json={"status": "paused"})


def test_approval_is_published_for_the_browser_and_for_mail_only(client):
    department = "Согласование " + uuid4().hex[:6]
    # By content, without the permission to read content.
    rule = block_policy(client, name="Слова в браузере " + uuid4().hex[:6], channel="web", mode="approval", location="any", condition="keyword", value="секретно",
                        inspect_content=False, department=department)
    client.post("/api/v1/policies/" + rule["id"] + "/review", json={"version": rule["version"], "comment": "Проверено"})
    r = publish(client, rule)
    assert r.status_code == 422 and "содержим" in r.json()["detail"], r.text
    # A channel that has nothing to hold.
    rule = block_policy(client, name="Печать " + uuid4().hex[:6], channel="print", mode="approval", location="any", condition="any", value="", inspect_content=False,
                        department=department)
    client.post("/api/v1/policies/" + rule["id"] + "/review", json={"version": rule["version"], "comment": "Проверено"})
    r = publish(client, rule)
    assert r.status_code == 422 and "Веб и облака" in r.json()["detail"], r.text
