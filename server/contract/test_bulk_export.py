"""Mass export (owner, 30.11.2026: «ещё должна быть массовая выгрузка. И кто сделал его. Данные не должны уйти»): the rule
the officer sets — how many files within how many minutes, on which channels, whether the agent stops the export — and
its way to the agents; an export an agent tells of is an incident of the person who did it, its files are in the
quarantine under the name of the rule, and what the agent refused or took back counts as a block only while the rule
stops exports on that channel."""

from uuid import uuid4

from app.database import now
from test_system import audited, client, make_agent  # noqa: F401

DEFAULT = {"enabled": True, "files": 20, "minutes": 10, "action": "block", "channels": ["usb", "web"], "severity": "critical"}


def send(client, headers, *events):
    r = client.post("/api/v1/agents/events:batch", headers=headers, json={"events": [{"event_id": str(uuid4()), "occurred_at": now()} | event for event in events]})
    assert r.status_code == 200, r.text
    return r.json()


def export(username, files=21, channel="usb", status="blocked", **extra):
    """The event of an agent about one mass export."""
    details = {"channel": channel, "files": files, "limit": 20, "minutes": 10, "action": "block" if status == "blocked" else "alert",
               "names": [f"ведомость-{n}.xlsx" for n in range(files)], "size": 2048 * files, "place": "SN-BULK Kingston DataTraveler",
               "first_at": now(), "last_at": now(), "taken_back": files if status == "blocked" else 0,
               "enforcement_status": status, "enforcement_mechanism": "agent.bulk"} | extra
    if channel == "usb":
        details |= {"serial": "SN-BULK", "model": "Kingston DataTraveler", "removable": True}
    return {"event_type": "bulk.export", "username": username, "details": details}


def taken(username, name, event_type="file.bulk_taken", **extra):
    """A file of the burst the agent took back off the medium."""
    return {"event_type": event_type, "username": username,
            "details": {"path": "E:\\" + name, "size": 2048, "serial": "SN-BULK", "removable": True, "bulk_export": True, "enforcement_status": "quarantined",
                        "enforcement_mechanism": "agent.removable.quarantine", "quarantine_id": uuid4().hex, "sha256": uuid4().hex + uuid4().hex,
                        "blocked_by": [{"name": "Массовая выгрузка"}]} | extra}


def events_of(client, endpoint):
    return client.get("/api/v1/events", params={"endpoint_id": endpoint, "limit": 100}).json()["items"]


def register_bulk_agent(client, headers):
    beat = client.post("/api/v1/agents/heartbeat", headers=headers, json={"username": "KAZTBU\\student", "capabilities": ["usb.audit", "file.quarantine", "bulk.export"]})
    assert beat.status_code == 200, beat.text


def test_the_rule_of_mass_export_is_set_in_the_console_and_travels_to_the_agents(client):
    assert client.get("/api/v1/settings/bulk-export").json() == DEFAULT
    for wrong in ({"files": 1}, {"minutes": 0}, {"minutes": 2000}, {"action": "maybe"}, {"channels": ["fax"]}, {"severity": "urgent"}, {"channels": []}):
        assert client.put("/api/v1/settings/bulk-export", json=DEFAULT | wrong).status_code == 422, wrong
    try:
        chosen = DEFAULT | {"files": 30, "minutes": 5, "action": "alert", "channels": ["usb", "cloud", "usb"], "severity": "high"}
        r = client.put("/api/v1/settings/bulk-export", json=chosen)
        assert r.status_code == 200, r.text
        assert r.json()["channels"] == ["usb", "cloud"]
        assert client.get("/api/v1/settings/bulk-export").json() == chosen | {"channels": ["usb", "cloud"]}
        assert audited("settings.bulk_export_changed", "") >= 1
        _, headers, _ = make_agent(client)
        assert client.get("/api/v1/agents/policy", headers=headers).json()["bulk_export"] == {"enabled": True, "files": 30, "minutes": 5, "action": "alert", "channels": ["usb", "cloud"]}
        # Switched off, it may name no channel; the agent learns it is off.
        assert client.put("/api/v1/settings/bulk-export", json=DEFAULT | {"enabled": False, "channels": []}).status_code == 200
        assert client.get("/api/v1/agents/policy", headers=headers).json()["bulk_export"]["enabled"] is False
    finally:
        assert client.put("/api/v1/settings/bulk-export", json=DEFAULT).status_code == 200


def test_a_mass_export_is_an_incident_of_the_person_its_files_are_in_quarantine_and_it_is_a_block(client):
    assert client.put("/api/v1/settings/bulk-export", json=DEFAULT).status_code == 200
    identity, headers, _ = make_agent(client, department="Выгрузка " + uuid4().hex[:6])
    endpoint = identity["endpoint_id"]
    register_bulk_agent(client, headers)
    assert "bulk.export" in client.get("/api/v1/endpoints/" + endpoint).json()["capabilities"]
    person = "aigerim." + uuid4().hex[:6]
    user = "KAZTBU\\" + person

    first, second = taken(user, "ведомость-0.xlsx"), taken(user, "ведомость-1.xlsx")
    # The file that made the burst a mass export comes as a write to the medium, marked as taken by the counting.
    last = taken(user, "ведомость-20.xlsx", event_type="file.removable_write")
    answer = send(client, headers, first, second, last, export(user))
    assert len(answer["accepted"]) == 4

    found = [item for item in client.get("/api/v1/bulk-exports").json() if item["username"] == user]
    assert len(found) == 1
    item = found[0]
    assert item["title"] == "Массовая выгрузка на съёмный носитель: 21 файл за 10 мин"
    hostname = client.get("/api/v1/endpoints/" + endpoint).json()["hostname"]
    assert (item["outcome"], item["severity"], item["hostname"], item["endpoint_id"]) == ("blocked", "critical", hostname, endpoint)
    assert item["details"]["files"] == 21 and item["details"]["place"] == "SN-BULK Kingston DataTraveler"
    incident = client.get("/api/v1/incidents/" + item["incident"]["id"]).json()
    assert incident["title"] == item["title"] and incident["severity"] == "critical" and incident["username"] == person
    assert incident["number"] == item["incident"]["number"] and incident["status"] == "new"

    # The files taken back are in the quarantine under the name of the rule; what was taken counts as a block.
    kept = client.get("/api/v1/quarantine", params={"endpoint_id": endpoint}).json()["items"]
    assert sorted(i["path"] for i in kept) == ["E:\\ведомость-0.xlsx", "E:\\ведомость-1.xlsx", "E:\\ведомость-20.xlsx"]
    assert all(i["policies"] == "Массовая выгрузка" and i["username"] == user for i in kept)
    outcomes = {e["event_type"]: e["outcome"] for e in events_of(client, endpoint)}
    assert outcomes == {"file.bulk_taken": "blocked", "file.removable_write": "blocked", "bulk.export": "blocked"}

    # The person tries again the same day: still one incident, which now holds both exports.
    send(client, headers, export(user, files=25))
    again = [item for item in client.get("/api/v1/bulk-exports").json() if item["username"] == user]
    assert len(again) == 2 and {a["incident"]["id"] for a in again} == {incident["id"]}
    assert len(client.get("/api/v1/incidents/" + incident["id"]).json()["event_ids"]) == 2

    # A file refused in the browser is a block while the rule stops exports through the browser.
    send(client, headers, {"event_type": "web.upload", "username": user, "details": {"filename": "база.xlsx", "domain": "drive.google.com", "size": 10,
                                                                                    "enforcement_status": "blocked", "enforcement_mechanism": "browser.extension",
                                                                                    "bulk_export": True, "reason": "bulk_export"}})
    upload = next(e for e in events_of(client, endpoint) if e["event_type"] == "web.upload")
    assert upload["outcome"] == "blocked"


def test_a_mass_export_under_the_mode_alert_is_told_and_nothing_counts_as_blocked(client):
    try:
        assert client.put("/api/v1/settings/bulk-export", json=DEFAULT | {"action": "alert", "severity": "high"}).status_code == 200
        identity, headers, _ = make_agent(client)
        endpoint = identity["endpoint_id"]
        register_bulk_agent(client, headers)
        user = "KAZTBU\\daniyar." + uuid4().hex[:6]
        send(client, headers, export(user, files=40, channel="web", status="audit", domain="mega.nz"),
             taken(user, "ещё.xlsx", event_type="file.removable_write"))
        item = next(item for item in client.get("/api/v1/bulk-exports").json() if item["username"] == user)
        assert item["title"] == "Массовая выгрузка через браузер: 40 файлов за 10 мин"
        assert (item["outcome"], item["severity"]) == ("audit", "high")
        assert client.get("/api/v1/incidents/" + item["incident"]["id"]).json()["severity"] == "high"
        # Something the agent took although the rule only tells is not confirmed as a block.
        written = next(e for e in events_of(client, endpoint) if e["event_type"] == "file.removable_write")
        assert written["outcome"] == "unverified"
    finally:
        assert client.put("/api/v1/settings/bulk-export", json=DEFAULT).status_code == 200


def test_bulk_export_status_describes_verified_recovery_and_counts_browser_attempts_separately(client):
    identity, headers, _ = make_agent(client)
    register_bulk_agent(client, headers)
    user = "KAZTBU\\partial." + uuid4().hex[:6]
    send(client, headers, export(user, taken_back=0), export(user, taken_back=2),
         export(user, status="failed", action="block", taken_back=3), export(user, channel="web", taken_back=0),
         taken(user, "не-изъят.xlsx", quarantine_id=""))
    events = events_of(client, identity["endpoint_id"])
    summaries = {(item["details"]["channel"], item["details"]["taken_back"]): item for item in events if item["event_type"] == "bulk.export"}
    for count in (0, 2, 3):
        assert summaries["usb", count]["outcome"] == summaries["usb", count]["enforcement_status"] == "failed"
    assert summaries["web", 0]["outcome"] == summaries["web", 0]["enforcement_status"] == "audit"
    file = next(item for item in events if item["event_type"] == "file.bulk_taken")
    assert file["outcome"] == "unverified"
