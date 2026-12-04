"""The search of events (UI-03) and the restriction of processing (DT-05) as they meet real data: account names in
Cyrillic, a period asked for in local time, an incident that holds more events than one statement may list."""

from uuid import uuid4

from sqlalchemy import insert, text

from app.database import Event, Incident, IncidentEvent, Session, now
from test_system import client, make_agent, make_policy  # noqa: F401


def send(client, headers, *events):
    batch = [{"event_id": str(uuid4()), "event_type": "usb.observed", "occurred_at": moment or now(), "username": username,
              "details": {"serial": "Q-" + uuid4().hex[:8]}} for username, moment in events]
    r = client.post("/api/v1/agents/events:batch", headers=headers, json={"events": batch})
    assert r.status_code == 200, r.text
    return [e["event_id"] for e in batch]


def found(client, endpoint_id, **params):
    r = client.get("/api/v1/events", params={"endpoint_id": endpoint_id, "limit": 500} | params)
    assert r.status_code == 200, r.text
    return {e["id"] for e in r.json()["items"]}


def restrict(client, account):
    r = client.post("/api/v1/processing-restrictions", json={"account": account, "basis": "Заявление № 7 от 20.11.2026"})
    assert r.status_code == 201, r.text
    return r.json()


def lift(client, restriction):
    r = client.post(f"/api/v1/processing-restrictions/{restriction['id']}/lift", json={"reason": "Заявление отозвано"})
    assert r.status_code == 200, r.text


def test_an_account_in_cyrillic_is_one_account(client):
    """SQLite, and PostgreSQL in the C locale, fold the case of Latin letters only: «PC01\\Айгерим» was not found as
    «айгерим», and a restriction of the built-in «Администратор» left its events in the lists and the exports."""
    identity, headers, _ = make_agent(client, department="Accounts " + uuid4().hex[:6])
    computer = identity["endpoint_id"]
    aigerim, aigerim_mail, other, admin, admin_local, latin = send(
        client, headers, ("PC01\\Айгерим", None), ("АЙГЕРИМ@kaztbu.edu.kz", None), ("Айгерим.С", None), ("Администратор", None),
        ("PC01\\администратор", None), ("ivanov", None))
    assert found(client, computer, username="айгерим") == {aigerim, aigerim_mail}
    assert found(client, computer, username="KAZTBU\\АЙГЕРИМ") == {aigerim, aigerim_mail}
    assert found(client, computer, username="Администратор") == {admin, admin_local}
    assert found(client, computer, username="айгерим.с") == {other}

    restriction = restrict(client, "PC01\\Айгерим")
    second = restrict(client, "Администратор")
    try:
        assert restriction["account"] == "айгерим" and second["account"] == "администратор"
        assert found(client, computer) == {other, latin}
        exported = client.get("/api/v1/reports/events.csv", params={"endpoint_id": computer})
        assert exported.status_code == 200 and other in exported.text
        assert not {aigerim, aigerim_mail, admin, admin_local} & {line.split(",")[0].strip('"') for line in exported.text.splitlines()}
    finally:
        lift(client, restriction)
        lift(client, second)
    assert found(client, computer) == {aigerim, aigerim_mail, other, admin, admin_local, latin}


def test_a_period_is_two_moments_in_any_time_zone(client):
    """The console asks for the days chosen as the local midnights; an API client may write the zone as it likes. The
    bounds used to be compared with the stored moments as text: «+05:00» and «Z» cut the period at the wrong hour."""
    identity, headers, _ = make_agent(client, department="Period " + uuid4().hex[:6])
    computer = identity["endpoint_id"]
    # In Almaty (UTC+5): 19 Nov 23:30, 20 Nov 00:00:00 sharp, 20 Nov 00:30, 20 Nov 23:30, 21 Nov 00:30.
    before, midnight, early, late, after = send(client, headers, ("", "2026-11-19T18:30:00Z"), ("", "2026-11-19T19:00:00Z"),
                                                ("", "2026-11-19T19:30:00.250000+00:00"), ("", "2026-11-20T23:30:00+05:00"), ("", "2026-11-20T19:30:00Z"))
    day = {midnight, early, late}
    assert found(client, computer, since="2026-11-20T00:00:00+05:00", until="2026-11-20T23:59:59.999999+05:00") == day
    # The form the console sends: the stored form of the local midnights.
    assert found(client, computer, since="2026-11-19T19:00:00.000000+00:00", until="2026-11-20T18:59:59.999999+00:00") == day
    assert found(client, computer, since="2026-11-19T19:00:00Z") == day | {after}
    assert found(client, computer, until="2026-11-19T23:59:59+05:00") == {before}
    exported = client.get("/api/v1/reports/events.csv", params={"endpoint_id": computer, "since": "2026-11-20T00:00:00+05:00", "until": "2026-11-20T23:59:59+05:00"})
    assert exported.status_code == 200 and all(event in exported.text for event in day) and before not in exported.text and after not in exported.text
    for value in ("вчера", "2026-11-20", "2026-11-20T00:00:00"):
        r = client.get("/api/v1/events", params={"endpoint_id": computer, "since": value})
        assert r.status_code == 422 and r.json()["detail"][0]["loc"] == ["query", "since"], (value, r.text)
    assert client.get("/api/v1/reports/events.csv", params={"until": "20.11.2026"}).status_code == 422


def test_an_incident_of_more_events_than_one_statement_may_list(client):
    """A whole folder copied to a stick within the grouping hour makes one incident of tens of thousands of events. Its
    card, its notice of a breach and the event list while its person is restricted used to bind one value per event:
    above 32 766 (SQLite) the statement failed and the card could not be opened."""
    department = "Large " + uuid4().hex[:6]
    identity, headers, _ = make_agent(client, department=department)
    computer = identity["endpoint_id"]
    rule = make_policy(client, name="Папка на флешку " + uuid4().hex[:6], condition="any", value=str(uuid4()), department=department, create_incident=True)
    assert client.post("/api/v1/policies/" + rule["id"] + "/status", json={"status": "active"}).status_code == 200
    person = "large.person-" + uuid4().hex[:6]
    first = send(client, headers, ("KAZTBU\\" + person, "2026-11-20T09:00:00+05:00"))[0]
    incident = next(i for i in client.get("/api/v1/incidents").json() if i["policy_id"] == rule["id"])
    total = 33000
    rows = [{"id": str(uuid4()), "endpoint_id": computer, "event_type": "file.removable_write", "occurred_at": f"2026-11-20T05:{n // 1000:02d}:{n % 60:02d}.{n:06d}+00:00",
             "received_at": now(), "username": "KAZTBU\\" + person, "severity": "medium", "outcome": "audit", "details": {"filename": f"file-{n}.docx"}, "matches": []}
            for n in range(total)]
    added = [row["id"] for row in rows]
    with Session() as db:
        if db.get_bind().dialect.name == "postgresql":
            # The report must stay fast when statistics still describe the incident's first event.
            db.execute(text("ANALYZE dlp_events"))
            db.execute(text("ANALYZE incident_events"))
        for start in range(0, total, 5000):
            db.execute(insert(Event), rows[start:start + 5000])
            db.execute(insert(IncidentEvent), [{"incident_id": incident["id"], "event_id": event} for event in added[start:start + 5000]])
        db.get(Incident, incident["id"]).event_ids = [first] + added
        db.commit()
    restriction = None
    try:
        card = client.get("/api/v1/incidents/" + incident["id"])
        assert card.status_code == 200, card.text[:300]
        detail = card.json()
        assert detail["events_total"] == total + 1 and len(detail["events"]) == 500 and len(detail["event_ids"]) == total + 1
        newest = max(rows, key=lambda row: row["occurred_at"])["id"]
        assert detail["events"][0]["id"] == newest and all(e["endpoint_id"] == computer for e in detail["events"])
        oldest = client.get("/api/v1/incidents/" + incident["id"], params={"events_offset": total, "events_limit": 10}).json()
        assert [e["id"] for e in oldest["events"]] == [first] and oldest["events_total"] == total + 1
        assert client.get("/api/v1/incidents/" + incident["id"], params={"events_limit": "all"}).status_code == 422
        notice = client.get(f"/api/v1/incidents/{incident['id']}/breach-notice")
        assert notice.status_code == 200, notice.text[:300]

        # Restricted, the person's events of the open incident stay in the list: the investigation needs them.
        restriction = restrict(client, person)
        listed = client.get("/api/v1/events", params={"endpoint_id": computer, "limit": 10})
        assert listed.status_code == 200 and listed.json()["total"] == total + 1, listed.text[:300]
        assert client.get("/api/v1/events", params={"q": person, "limit": 10}).json()["total"] == total + 1
    finally:
        if restriction:
            lift(client, restriction)
        client.post("/api/v1/policies/" + rule["id"] + "/status", json={"status": "paused"})
        # The other scenarios list incidents with their event_ids: the large one is taken back to its first event.
        with Session() as db:
            for start in range(0, total, 5000):
                chunk = added[start:start + 5000]
                db.query(IncidentEvent).filter(IncidentEvent.event_id.in_(chunk)).delete(synchronize_session=False)
                db.query(Event).filter(Event.id.in_(chunk)).delete(synchronize_session=False)
            db.get(Incident, incident["id"]).event_ids = [first]
            db.commit()
