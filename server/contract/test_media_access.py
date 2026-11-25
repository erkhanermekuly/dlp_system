"""Removable media closed by default.

A rule of the channel «usb» with the condition «untrusted» in the mode Block makes the agent take away every medium
that is not allowed on its computer. The person asks for access from the computer; the security officer opens that
medium on that computer for a time, or refuses, and may close it early. An opened medium is still watched.
"""

from datetime import datetime, timedelta, timezone
from uuid import uuid4

from test_enterprise import future
from test_removable_block import published, stored
from test_system import client, make_agent, make_policy  # noqa: F401
from test_system import audited
from app.database import now


def closed_media(c, department):
    """The rule that closes media, for one department of the test (every test has its own)."""
    rule = make_policy(c, name="Носители закрыты " + uuid4().hex[:6], channel="usb", condition="untrusted", mode="block", department=department,
                       severity="medium", create_incident=False)
    r = c.post("/api/v1/policies/" + rule["id"] + "/status", json={"status": "active"})
    assert r.status_code == 422 and "подтвердите" in r.json()["detail"], r.text  # a blocking rule is confirmed first
    assert c.post("/api/v1/policies/" + rule["id"] + "/review", json={"version": 1, "comment": "Условие и область действия проверены"}).status_code in (200, 201)
    assert c.post("/api/v1/policies/" + rule["id"] + "/status", json={"status": "active"}).status_code == 200
    return rule


def medium(kind, serial, **more):
    details = {"path": "E:\\", "device_type": "removable_storage", "removable": True, "serial": serial, "model": "General UDisk USB Device",
               "transport": "usb", "enforcement_status": "audit"} | more
    return {"event_id": str(uuid4()), "event_type": kind, "occurred_at": now(), "details": details}


def allowed(c, headers, rule):
    policy = next(p for p in c.get("/api/v1/agents/policy", headers=headers).json()["policies"] if p["id"] == rule["id"])
    return {m["serial"]: m["expires_at"] for m in policy["trusted_media"]}


def test_a_medium_is_closed_until_the_officer_opens_it_on_that_computer(client):
    department = "Носители " + uuid4().hex[:6]
    identity, headers, _ = make_agent(client, department=department)
    other, other_headers, _ = make_agent(client, department=department)
    rule = closed_media(client, department)
    stick = "STICK-" + uuid4().hex[:10]
    assert stick not in allowed(client, headers, rule)  # (media trusted for every department by other scenarios may be listed)

    # The agent took the medium away and the person asked for access.
    taken = medium("usb.media_blocked", stick, enforcement_status="ejected", enforcement_mechanism="agent.removable.eject")
    asked = medium("usb.access_requested", stick)
    again = medium("usb.access_requested", stick)
    assert client.post("/api/v1/agents/events:batch", headers=headers, json={"events": [taken, asked, again]}).status_code == 200
    row = stored(client, identity, taken["event_id"])
    assert row["outcome"] == "blocked" and row["details"]["trusted"] is False and rule["id"] in [m["id"] for m in row["matches"]], row
    requests = [r for r in client.get("/api/v1/approvals").json() if r["serial"] == stick]
    assert len(requests) == 1, requests  # asking twice is one request
    request = requests[0]
    assert request["status"] == "pending" and request["endpoint_id"] == identity["endpoint_id"] and request["model"] == "General UDisk USB Device"
    assert request["hostname"] and request["department"] == department
    assert audited("media.access_requested", request["id"]) == 1
    # The officer is told in the notification centre, and the notice stays unread until the request is decided.
    notice = next(n for n in client.get("/api/v1/notifications").json() if n.get("request_id") == request["id"])
    assert notice["kind"] == "media_request" and notice["read"] is False and request["hostname"] in notice["title"] and "General UDisk" in notice["title"]

    # The officer opens it for two hours: on that computer only.
    r = client.post("/api/v1/approvals/" + request["id"] + "/decision", json={"decision": "approved", "comment": "Срочная передача отчёта", "hours": 2})
    assert r.status_code == 200, r.text
    until = datetime.fromisoformat(allowed(client, headers, rule)[stick])
    assert timedelta(minutes=115) < until - datetime.now(timezone.utc) < timedelta(minutes=125)
    assert stick not in allowed(client, other_headers, rule)
    grant = next(g for g in client.get("/api/v1/media-grants").json() if g["serial"] == stick)
    assert grant["state"] == "active" and grant["endpoint_id"] == identity["endpoint_id"] and grant["hostname"] == request["hostname"]
    decided = next(r for r in client.get("/api/v1/approvals").json() if r["id"] == request["id"])
    assert decided["status"] == "approved" and decided["decision"]["minutes"] == 120 and decided["decision"]["grant_id"] == grant["id"]
    assert not [n for n in client.get("/api/v1/notifications").json() if n.get("request_id") == request["id"]]  # decided: no longer waiting
    assert client.post("/api/v1/approvals/" + request["id"] + "/decision", json={"decision": "rejected", "comment": "Повторное решение"}).status_code == 409

    # While it is open the medium counts as trusted there and nowhere else; files on it are still judged.
    written = {"event_id": str(uuid4()), "event_type": "file.removable_write", "occurred_at": now(),
               "details": {"path": "E:\\отчёт.docx", "removable": True, "serial": stick, "size": 10, "enforcement_status": "audit"}}
    elsewhere = dict(written, event_id=str(uuid4()))
    assert client.post("/api/v1/agents/events:batch", headers=headers, json={"events": [written]}).status_code == 200
    assert client.post("/api/v1/agents/events:batch", headers=other_headers, json={"events": [elsewhere]}).status_code == 200
    assert stored(client, identity, written["event_id"])["details"]["trusted"] is True
    assert stored(client, other, elsewhere["event_id"])["details"]["trusted"] is False

    # Closed early: at the next exchange the agent no longer has it.
    assert client.post("/api/v1/media-grants/" + grant["id"] + "/revoke").status_code == 200
    assert stick not in allowed(client, headers, rule)
    assert client.post("/api/v1/media-grants/" + grant["id"] + "/revoke").status_code == 409
    assert next(g for g in client.get("/api/v1/media-grants").json() if g["id"] == grant["id"])["state"] == "revoked"
    assert audited("media.access_granted", grant["id"]) == 1 and audited("media.access_revoked", grant["id"]) == 1


def test_refusal_a_medium_without_a_number_and_access_without_a_request(client):
    department = "Носители " + uuid4().hex[:6]
    identity, headers, _ = make_agent(client, department=department)
    rule = closed_media(client, department)

    refused = "STICK-" + uuid4().hex[:10]
    assert client.post("/api/v1/agents/events:batch", headers=headers, json={"events": [medium("usb.access_requested", refused)]}).status_code == 200
    request = next(r for r in client.get("/api/v1/approvals").json() if r["serial"] == refused)
    assert client.post("/api/v1/approvals/" + request["id"] + "/decision", json={"decision": "rejected", "comment": "Личный носитель"}).status_code == 200
    assert refused not in allowed(client, headers, rule)
    assert not [g for g in client.get("/api/v1/media-grants").json() if g["serial"] == refused]
    # Refused once, the person may ask again later: that is a new request.
    assert client.post("/api/v1/agents/events:batch", headers=headers, json={"events": [medium("usb.access_requested", refused)]}).status_code == 200
    assert len([r for r in client.get("/api/v1/approvals").json() if r["serial"] == refused]) == 2

    # A medium without a serial number cannot be told from another: it is blocked, and there is nothing to open.
    nameless = medium("usb.media_blocked", "", enforcement_status="ejected", enforcement_mechanism="agent.removable.eject")
    del nameless["details"]["serial"]
    asked = medium("usb.access_requested", "")
    del asked["details"]["serial"]
    before = len(client.get("/api/v1/approvals").json())
    assert client.post("/api/v1/agents/events:batch", headers=headers, json={"events": [nameless, asked]}).status_code == 200
    assert stored(client, identity, nameless["event_id"])["outcome"] == "blocked"
    assert len(client.get("/api/v1/approvals").json()) == before

    # The officer may open a medium on their own, and a new term replaces the old one.
    own = "STICK-" + uuid4().hex[:10]
    for bad in ({"minutes": -5}, {"minutes": 366 * 24 * 60 + 1}, {"serial": "x"}, {"reason": "мало"}, {"endpoint_id": str(uuid4())}):
        body = {"serial": own, "endpoint_id": identity["endpoint_id"], "minutes": 240, "reason": "Перенос архива кафедры"} | bad
        assert client.post("/api/v1/media-grants", json=body).status_code == 422, bad
    first = client.post("/api/v1/media-grants", json={"serial": own, "endpoint_id": identity["endpoint_id"], "hours": 4, "reason": "Перенос архива кафедры"})
    assert first.status_code == 201, first.text
    second = client.post("/api/v1/media-grants", json={"serial": own, "endpoint_id": identity["endpoint_id"], "minutes": 15, "reason": "Срок сокращён до четверти часа"})
    assert second.status_code == 201
    until = datetime.fromisoformat(allowed(client, headers, rule)[own])
    assert timedelta(minutes=13) < until - datetime.now(timezone.utc) < timedelta(minutes=16)  # the term is given in minutes
    states = {g["id"]: g["state"] for g in client.get("/api/v1/media-grants").json() if g["serial"] == own}
    assert states == {first.json()["id"]: "revoked", second.json()["id"]: "active"}

    # A medium trusted for the whole department is allowed too, without a grant.
    shared = "SHARED-" + uuid4().hex[:8]
    assert client.post("/api/v1/trusted-devices", json={"serial": shared, "name": "Служебный носитель", "reason": "Synthetic fixture", "expires_at": future(),
                                                        "department": department}).status_code == 201
    assert shared in allowed(client, headers, rule)


def test_an_opened_medium_is_still_not_a_way_out_for_personal_data(client):
    department = "Носители " + uuid4().hex[:6]
    identity, headers, _ = make_agent(client, department=department)
    closed_media(client, department)
    content = published(client, department=department, location="removable")  # files with an IIN on any removable medium
    stick = "STICK-" + uuid4().hex[:10]
    assert client.post("/api/v1/media-grants", json={"serial": stick, "endpoint_id": identity["endpoint_id"], "hours": 2, "reason": "Срочная передача отчёта"}).status_code == 201
    taken = {"event_id": str(uuid4()), "event_type": "file.inspected", "occurred_at": now(),
             "details": {"path": "E:\\ведомость.pdf", "removable": True, "serial": stick, "inspection_status": "inspected", "classifications": [{"id": "kz_iin", "count": 1}],
                         "local_rule_matches": [], "rule_errors": [], "enforcement_status": "quarantined", "enforcement_mechanism": "agent.removable.quarantine",
                         "quarantine_id": uuid4().hex, "sha256": "0" * 64}}
    assert client.post("/api/v1/agents/events:batch", headers=headers, json={"events": [taken]}).status_code == 200
    row = stored(client, identity, taken["event_id"])
    assert row["details"]["trusted"] is True and row["outcome"] == "blocked" and content["id"] in [m["id"] for m in row["matches"]], row


def test_a_medium_windows_did_not_install_is_a_block_of_the_rule(client):
    """US-02: under the rule, the agent keeps the device installation restrictions of Windows; a medium that is not
    allowed is never installed, has no volume, and is reported with the mechanism «windows.device_install»."""
    department = "Установка " + uuid4().hex[:6]
    identity, headers, _ = make_agent(client, department=department)
    closed_media(client, department)
    stick = "HELD-" + uuid4().hex[:10]
    refused = medium("usb.media_blocked", stick, path="", enforcement_status="blocked", enforcement_mechanism="windows.device_install",
                     pnp_device_id="USBSTOR\\DISK&VEN_GENERAL&PROD_UDISK\\" + stick + "&0")
    # Without a rule that keeps media away the same claim is not believed.
    elsewhere, other_headers, _ = make_agent(client, department="Без правила " + uuid4().hex[:6])
    claimed = medium("usb.media_blocked", stick, path="", enforcement_status="blocked", enforcement_mechanism="windows.device_install")
    assert client.post("/api/v1/agents/events:batch", headers=headers, json={"events": [refused]}).status_code == 200
    assert client.post("/api/v1/agents/events:batch", headers=other_headers, json={"events": [claimed]}).status_code == 200
    assert stored(client, identity, refused["event_id"])["outcome"] == "blocked"
    assert stored(client, elsewhere, claimed["event_id"])["outcome"] == "unverified"
