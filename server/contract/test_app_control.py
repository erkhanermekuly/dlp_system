"""Programs and desktop messengers (ТЗ 2.1, MS-02, MS-03): the channel «app».

A policy of the channel names programs: messengers of a catalogue by identifier, any other program by the name of its
executable file. In the mode Block the agent closes a listed program as soon as it starts (mechanism
agent.process.terminate) and reports every launch; in Audit and Alert it registers the launch and the files the
program sends. The server publishes such rules, judges the events of the agent by them and opens incidents.
"""

from uuid import uuid4

from sqlalchemy import select

from app.database import Endpoint, OperationalAlert, Publication, Session, now
from test_operations import run_monitor
from test_removable_block import publish, stored
from test_system import client, make_agent, make_policy  # noqa: F401

# Everything an agent may say it can do.
CAPABILITIES = ["usb.audit", "file.audit", "usb.policy", "file.classification", "user.notice", "removable.write.audit", "file.quarantine", "web.upload",
                "media.eject", "watch.screen", "session.screen", "session.terminal", "live.screen", "discovery.scan", "mtls.tpm", "mtls.software",
                "selfprotect", "selfprotect.service", "selfprotect.guard", "app.control", "intercept.standard",
                "clipboard.ai", "screen.capture", "file.process", "app.file_transfer", "usb.install_policy", "device.audit", "command.audit",
                "file.quarantine.release", "file.cloud"]


def program_policy(c, department, **changes):
    return make_policy(c, **({"name": "Мессенджеры " + uuid4().hex[:6], "channel": "app", "condition": "application", "value": "telegram,whatsapp",
                              "mode": "block", "severity": "high", "department": department} | changes))


def in_force(c, p):
    r = c.post("/api/v1/policies/" + p["id"] + "/review", json={"version": p["version"], "comment": "Условие и область действия проверены"})
    assert r.status_code in (200, 201), r.text
    r = publish(c, p)
    assert r.status_code == 200, r.text
    return p


def program_event(event_type, **details):
    return {"event_id": str(uuid4()), "event_type": event_type, "occurred_at": now(), "username": "LAB\\user", "details": details}


def alert(key):
    with Session() as db:
        found = db.scalar(select(OperationalAlert).where(OperationalAlert.key == key))
        return found.status if found else None


def test_a_rule_names_messengers_of_the_catalogue_or_executable_files(client):
    department = "Программы " + uuid4().hex[:6]
    p = program_policy(client, department, value=" Telegram, whatsapp ,telegram, AnyDesk.EXE", inspect_content=True, mode="audit")
    assert p["channel"] == "app" and p["condition"] == "application"
    assert p["value"] == "telegram,whatsapp,anydesk.exe"  # lower-cased, each once
    assert p["inspect_content"] is False  # a program is known by what it is, not by what it holds

    def refused(**changes):
        body = {"name": "Отказ " + uuid4().hex[:6], "channel": "app", "condition": "application", "value": "telegram", "department": department} | changes
        return client.post("/api/v1/policies", json=body).status_code == 422

    assert refused(value="icq")  # neither in the catalogue nor an executable file
    assert refused(value="telegram, my app.exe")
    assert refused(value=".exe")
    assert refused(value="")
    assert refused(value=",".join(f"app{n}.exe" for n in range(21)))
    assert not refused(value=",".join(f"app{n}.exe" for n in range(20)))
    assert not refused(value="telegram,whatsapp,viber,signal,discord,skype,wechat")  # the whole catalogue
    assert refused(condition="any")  # the channel works with its own condition only
    assert refused(channel="file")  # and the condition with its own channel only
    assert refused(location="removable")


def test_block_is_published_like_the_other_rules_the_agent_carries_out(client):
    department = "Запрет программ " + uuid4().hex[:6]
    identity, headers, _ = make_agent(client, department)
    _, outside, _ = make_agent(client, "Другой отдел " + uuid4().hex[:6])
    p = program_policy(client, department)
    # A blocking rule is confirmed before it is published; no protocol of a physical test is asked for.
    r = publish(client, p)
    assert r.status_code == 422 and "подтвердите" in r.json()["detail"], r.text
    assert publish(client, program_policy(client, department, mode="approval")).status_code == 422
    in_force(client, p)

    mine = {x["id"]: x for x in client.get("/api/v1/agents/policy", headers=headers).json()["policies"]}
    assert (mine[p["id"]]["channel"], mine[p["id"]]["condition"], mine[p["id"]]["value"], mine[p["id"]]["mode"]) == ("app", "application", "telegram,whatsapp", "block")
    assert p["id"] not in [x["id"] for x in client.get("/api/v1/agents/policy", headers=outside).json()["policies"]]  # only the department named

    # The check of a rule in the console says what the rule would do.
    config = {k: p[k] for k in ("name", "channel", "condition", "value", "mode", "severity", "department")}

    def check(policy, **details):
        r = client.post("/api/v1/policies/test", json={"policy": policy, "event_type": "app.test", "details": details})
        assert r.status_code == 200, r.text
        return r.json()

    hit = check(config, application="telegram", program="Telegram.exe")
    assert hit["matched"] is True and hit["enforcement_status"] == "program" and hit["requested_action"] == "block", hit
    assert check(config, application="viber", program="Viber.exe")["matched"] is False
    assert check(config | {"mode": "audit"}, application="whatsapp")["enforcement_status"] == "audit"
    assert check(config | {"value": "anydesk.exe"}, application="", program="AnyDesk.EXE")["matched"] is True  # a file name, whatever its case

    # The agent confirms the rule with the status «program»: nothing counts that as a failed delivery.
    with Session() as db:
        db.get(Endpoint, identity["endpoint_id"]).enrolled_at = "2001-01-01T00:00:00+00:00"
        db.get(Publication, p["id"]).published_at = "2001-01-01T00:00:00+00:00"
        db.commit()
    keys = ["policy:" + identity["endpoint_id"] + ":" + p["id"], "enforcement:" + identity["endpoint_id"] + ":" + p["id"], "observer:" + identity["endpoint_id"] + ":app"]

    def beat(status, capabilities):
        r = client.post("/api/v1/agents/heartbeat", headers=headers, json={"username": "LAB\\user", "agent_version": "1.0.0", "capabilities": capabilities,
                                                                         "policy_state": {p["id"]: {"version": p["version"], "status": status}}})
        assert r.status_code == 200, r.text
        run_monitor()
        return client.get("/api/v1/endpoints/" + identity["endpoint_id"]).json()

    endpoint = beat("program", ["app.control", "app.file_transfer", "intercept.standard", "selfprotect.guard"])
    assert endpoint["status"] == "active" and {"app.control", "app.file_transfer", "intercept.standard", "selfprotect.guard"} <= set(endpoint["capabilities"]), endpoint
    assert [alert(key) for key in keys] == [None, None, None]
    # An agent that cannot close programs says so, and the computer needs attention.
    endpoint = beat("unsupported", ["file.audit"])
    assert endpoint["status"] == "attention"
    assert [alert(key) for key in keys] == ["open", None, "open"]
    beat("program", ["app.control"])
    assert [alert(key) for key in keys] == ["resolved", None, "resolved"]
    assert client.post("/api/v1/policies/" + p["id"] + "/status", json={"status": "paused"}).status_code == 200


def test_launches_and_file_transfers_are_judged_by_the_rules(client):
    department = "Мессенджеры " + uuid4().hex[:6]
    identity, headers, _ = make_agent(client, department)
    ban = in_force(client, program_policy(client, department, value="telegram,anydesk.exe"))
    watch = program_policy(client, department, value="whatsapp,telegram", mode="alert", severity="medium")
    tally = program_policy(client, department, value="viber", mode="audit", severity="low", create_incident=False)
    assert publish(client, watch).status_code == 200 and publish(client, tally).status_code == 200
    ours = {ban["id"], watch["id"], tally["id"]}
    blocked_by = [{"policy_id": ban["id"], "version": 1}]

    closed = program_event("app.launch_blocked", application="telegram", program="Telegram.exe", path="C:\\Users\\user\\AppData\\Roaming\\Telegram Desktop\\Telegram.exe",
                           product="Telegram Desktop", company="Telegram FZ-LLC", pid=4321, enforcement_status="terminated",
                           enforcement_mechanism="agent.process.terminate", blocked_by=blocked_by)
    survived = program_event("app.launch_blocked", application="", program="AnyDesk.exe", path="C:\\Program Files\\AnyDesk\\AnyDesk.exe", product="AnyDesk",
                             company="AnyDesk Software GmbH", pid=77, enforcement_status="failed", enforcement_mechanism="agent.process.terminate",
                             enforcement_reason="access_denied", blocked_by=blocked_by)
    # «terminated» without a rule of this device that forbids the program is only a claim.
    claimed = program_event("app.launch_blocked", application="signal", program="Signal.exe", path="C:\\Signal\\Signal.exe", product="Signal", company="Signal",
                            pid=5, enforcement_status="terminated", enforcement_mechanism="agent.process.terminate")
    started = program_event("app.launched", application="whatsapp", program="WhatsApp.exe", path="C:\\Program Files\\WindowsApps\\WhatsApp.exe", product="WhatsApp",
                            enforcement_status="audit", matched_by=[{"policy_id": watch["id"], "version": 1}])
    sent = program_event("app.file_transfer", application="telegram", program="Telegram.exe", path="C:\\Users\\user\\Documents\\ведомость.xlsx", size=20480,
                         sha256="0" * 64, inspection_status="inspected", classifications=[{"id": "kz_iin", "count": 3}], enforcement_status="audit")
    counted = program_event("app.launched", application="viber", program="Viber.exe", path="C:\\Viber\\Viber.exe", product="Viber", enforcement_status="audit")
    other = program_event("app.launched", application="discord", program="Discord.exe", path="C:\\Discord\\Discord.exe", product="Discord", enforcement_status="audit")
    r = client.post("/api/v1/agents/events:batch", headers=headers, json={"events": [closed, survived, claimed, started, sent, counted, other]})
    assert r.status_code == 200 and len(r.json()["accepted"]) == 7, r.text

    def row(event):
        found = stored(client, identity, event["event_id"])
        return found, {m["id"] for m in found["matches"]} & ours

    found, matched = row(closed)
    assert found["outcome"] == "blocked" and found["severity"] == "high" and matched == {ban["id"], watch["id"]}, found
    assert found["details"]["application"] == "telegram" and found["details"]["pid"] == 4321 and found["details"]["company"] == "Telegram FZ-LLC"
    found, matched = row(survived)  # the program was not closed; the rule is found by the name of its file
    assert found["outcome"] == "failed" and matched == {ban["id"]} and found["details"]["enforcement_reason"] == "access_denied", found
    found, matched = row(claimed)
    assert found["outcome"] == "unverified" and matched == set(), found
    found, matched = row(started)
    assert found["outcome"] == "audit" and found["severity"] == "medium" and matched == {watch["id"]}, found
    found, matched = row(sent)  # registered by the rule that watches; the rule that closes the program leaves nothing to send
    assert found["outcome"] == "audit" and matched == {watch["id"]}, found
    assert found["details"]["classifications"] == [{"id": "kz_iin", "count": 3}] and found["details"]["sha256"] == "0" * 64 and found["details"]["size"] == 20480
    found, matched = row(counted)
    assert found["outcome"] == "audit" and found["severity"] == "low" and matched == {tally["id"]}, found
    assert row(other)[1] == set()

    # Incidents follow the usual rule: one per rule that asks for it, joined by the events of the hour.
    incidents = {i["policy_id"]: i for i in client.get("/api/v1/incidents").json() if i["endpoint_id"] == identity["endpoint_id"]}
    assert set(incidents) == {ban["id"], watch["id"]}, incidents
    assert set(incidents[ban["id"]]["event_ids"]) == {closed["event_id"], survived["event_id"]}
    assert set(incidents[watch["id"]]["event_ids"]) == {closed["event_id"], started["event_id"], sent["event_id"]}
    assert incidents[ban["id"]]["severity"] == "high" and incidents[watch["id"]]["severity"] == "medium"

    # The events are found by their channel, and the overview counts the channel.
    listed = client.get("/api/v1/events?channel=app&endpoint_id=" + identity["endpoint_id"]).json()
    assert listed["total"] == 7 and all(e["event_type"].startswith("app.") for e in listed["items"])
    assert client.get("/api/v1/reports/summary").json()["channels"]["app"] >= 7
    # Only the family «app» is taken, not anything that begins like it.
    wrong = program_event("apps.launched", application="telegram")
    assert client.post("/api/v1/agents/events:batch", headers=headers, json={"events": [wrong]}).status_code == 422
    for p in (ban, watch, tally):
        assert client.post("/api/v1/policies/" + p["id"] + "/status", json={"status": "paused"}).status_code == 200


def test_every_block_the_agent_carries_out_is_confirmed_by_its_own_status(client):
    """The monitor expects the status of the mechanism — quarantine, browser, eject, program — and asks no protocol of
    a physical test for it: that protocol admits only the Windows prohibition of removable storage."""
    rules = {
        "quarantine": {"channel": "file", "condition": "extension", "value": "pdf", "location": "removable"},
        "browser": {"channel": "web", "condition": "extension", "value": "pdf"},
        "eject": {"channel": "usb", "condition": "untrusted"},
        "program": {"channel": "app", "condition": "application", "value": "telegram"},
    }
    for status, rule in rules.items():
        department = "Механизм " + status + " " + uuid4().hex[:6]
        identity, headers, _ = make_agent(client, department)
        p = in_force(client, make_policy(client, name="Block " + uuid4().hex[:6], mode="block", department=department, **rule))
        with Session() as db:
            db.get(Endpoint, identity["endpoint_id"]).enrolled_at = "2001-01-01T00:00:00+00:00"
            db.get(Publication, p["id"]).published_at = "2001-01-01T00:00:00+00:00"
            db.commit()
        delivery, protocol = "policy:" + identity["endpoint_id"] + ":" + p["id"], "enforcement:" + identity["endpoint_id"] + ":" + p["id"]
        for said, expected in (("audit", "open"), (status, "resolved")):
            r = client.post("/api/v1/agents/heartbeat", headers=headers, json={"username": "user", "policy_state": {p["id"]: {"version": 1, "status": said}}})
            assert r.status_code == 200, r.text
            run_monitor()
            assert (alert(delivery), alert(protocol)) == (expected, None), (status, said)
        assert client.post("/api/v1/policies/" + p["id"] + "/status", json={"status": "paused"}).status_code == 200


def test_an_agent_may_report_all_it_can_do(client):
    """The agent on Rust names more than twenty capabilities: all the known ones are kept, the unknown ones dropped."""
    identity, headers, _ = make_agent(client)
    assert len(CAPABILITIES) == 30
    r = client.post("/api/v1/agents/heartbeat", headers=headers, json={"username": "LAB\\user", "capabilities": CAPABILITIES + ["future.one", "future.two", "future.three"]})
    assert r.status_code == 200, r.text
    assert client.get("/api/v1/endpoints/" + identity["endpoint_id"]).json()["capabilities"] == CAPABILITIES
    many = [f"future.{n}" for n in range(41)]
    assert client.post("/api/v1/agents/heartbeat", headers=headers, json={"username": "LAB\\user", "capabilities": many}).status_code == 422
    assert client.post("/api/v1/agents/heartbeat", headers=headers, json={"username": "LAB\\user", "capabilities": many[:40]}).status_code == 200
