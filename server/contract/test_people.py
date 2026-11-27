"""The people the events name («Сотрудники»): what each account did over a period — matches of rules by severity,
refusals, incidents, computers — and the level of risk worked out of it. Every number of the level is in the answer."""

from urllib.parse import quote
from uuid import uuid4

from app.database import now
from test_system import client, make_agent, make_policy  # noqa: F401


def send(client, headers, username, event_type="usb.observed", count=1):
    events = [{"event_id": str(uuid4()), "event_type": event_type, "occurred_at": now(), "username": username,
               "details": {"serial": "PPL-" + uuid4().hex[:6]}} for _ in range(count)]
    assert client.post("/api/v1/agents/events:batch", headers=headers, json={"events": events}).status_code == 200
    return [e["event_id"] for e in events]


def people(client, **params):
    r = client.get("/api/v1/people", params=params)
    assert r.status_code == 200, r.text
    return r.json()


def test_people_are_ranked_by_a_level_of_risk_made_of_matches_and_incidents(client):
    mark = uuid4().hex[:6]
    department = "Люди " + mark
    identity, headers, _ = make_agent(client, department=department)
    rule = make_policy(client, name="Носители " + mark, condition="any", value=str(uuid4()), department=department, severity="high", create_incident=True)
    assert client.post("/api/v1/policies/" + rule["id"] + "/status", json={"status": "active"}).status_code == 200
    busy, calm, quiet = f"busy.{mark}", f"calm.{mark}", f"quiet.{mark}"
    try:
        # One person under two forms of the account: five events that match the rule, one open incident.
        send(client, headers, "KAZTBU\\" + busy.upper(), count=3)
        send(client, headers, busy + "@kaztbu.edu.kz", count=2)
        send(client, headers, calm)
        # Nothing of this person matches a rule: the rule is about media, the event about a file.
        send(client, headers, quiet, event_type="file.created")

        found = people(client, q=mark)
        assert [p["account"] for p in found["items"]] == [busy, calm, quiet], found["items"]
        assert found["total"] == 3 and found["days"] == 30
        assert found["counts"] == {"all": 3, "critical": 0, "high": 0, "medium": 1, "low": 1, "none": 1}
        model = found["model"]
        assert model["match_points"]["high"] == 8 and model["incident_open"] == 10 and model["incident_confirmed"] == 30 and model["match_cap"] == 100

        first, second, third = found["items"]
        assert (first["events"], first["matches"], first["blocked"]) == (5, 5, 0)
        assert first["matches_by_severity"] == {"high": 5}
        assert (first["incidents"], first["incidents_open"], first["incidents_confirmed"]) == (1, 1, 0)
        # 5 events of high severity at 8 points and one open incident at 10.
        assert (first["score_matches"], first["score_incidents"], first["score"], first["level"]) == (40, 10, 50, "medium")
        assert first["departments"] == [department]
        assert [(c["id"], c["events"], c["department"]) for c in first["computers"]] == [(identity["endpoint_id"], 5, department)]
        assert first["last_event_at"] and first["privileged"] is False and first["watched"] is False
        assert (second["score"], second["level"]) == (18, "low")
        assert (third["events"], third["matches"], third["score"], third["level"]) == (1, 0, 0, "none")

        # The filters: by level, by department, by the name of a computer.
        assert [p["account"] for p in people(client, q=mark, level="medium")["items"]] == [busy]
        assert people(client, q=mark, level="medium")["counts"]["all"] == 3
        assert people(client, q=mark, department=department)["total"] == 3
        assert people(client, q=mark, department="Другое подразделение")["total"] == 0
        hostname = client.get("/api/v1/endpoints/" + identity["endpoint_id"]).json()["hostname"]
        assert people(client, q=hostname.lower())["total"] == 3
        assert [p["account"] for p in people(client, q=mark, limit=1, offset=1)["items"]] == [calm]
        assert client.get("/api/v1/people", params={"level": "terrible"}).status_code == 422
        assert client.get("/api/v1/people", params={"days": 0}).status_code == 422
        assert client.get("/api/v1/people", params={"days": 400}).status_code == 422

        # A confirmed incident weighs more than an open one.
        incident = next(i for i in client.get("/api/v1/incidents").json() if i["policy_id"] == rule["id"] and i["username"] == busy)
        r = client.post(f"/api/v1/incidents/{incident['id']}/actions", json={"status": "confirmed", "comment": "Подтверждено проверкой"})
        assert r.status_code == 200, r.text
        confirmed = people(client, q=busy)["items"][0]
        assert (confirmed["incidents_open"], confirmed["incidents_confirmed"], confirmed["score"], confirmed["level"]) == (0, 1, 70, "high")

        # The card of the person, asked by any form of the account.
        r = client.get("/api/v1/people/" + quote(busy.upper() + "@kaztbu.edu.kz"))
        assert r.status_code == 200, r.text
        card = r.json()
        assert card["person"]["account"] == busy and card["person"]["score"] == 70 and card["restricted"] is False
        assert card["channels"] == [{"channel": "usb", "events": 5, "matches": 5}]
        assert len(card["trend"]) == 30 and sum(day["matches"] for day in card["trend"]) == 5 and sum(day["events"] for day in card["trend"]) == 5
        assert card["policies"] == [{"id": rule["id"], "name": rule["name"], "matches": 5}]
        assert [(i["id"], i["status"], i["severity"]) for i in card["incidents"]] == [(incident["id"], "confirmed", "high")]
        assert len(card["events"]) == 5 and {core for core in (e["event_type"] for e in card["events"])} == {"usb.observed"}
        assert {e["hostname"] for e in card["events"]} == {hostname}
        assert len(client.get("/api/v1/people/" + busy, params={"days": 7}).json()["trend"]) == 7
        assert client.get("/api/v1/people/" + f"nobody.{mark}").status_code == 404

        # A privileged account and a person under special control are marked.
        assert client.post("/api/v1/privileged-accounts", json={"account": calm, "name": "Администратор", "comment": "Тест"}).status_code == 201
        assert people(client, q=calm)["items"][0]["privileged"] is True

        # DT-05: a person whose processing is restricted leaves the list and has no card; lifting brings them back.
        r = client.post("/api/v1/processing-restrictions", json={"account": quiet, "basis": "Заявление № 7 от 27.11.2026"})
        assert r.status_code == 201, r.text
        assert [p["account"] for p in people(client, q=mark)["items"]] == [busy, calm]
        assert client.get("/api/v1/people/" + quiet).status_code == 404
        assert client.post(f"/api/v1/processing-restrictions/{r.json()['id']}/lift", json={"reason": "Заявление отозвано"}).status_code == 200
        assert people(client, q=mark)["total"] == 3
    finally:
        client.post("/api/v1/policies/" + rule["id"] + "/status", json={"status": "paused"})


def test_the_matches_of_a_period_add_no_more_than_their_cap(client):
    mark = uuid4().hex[:6]
    department = "Объём " + mark
    _, headers, _ = make_agent(client, department=department)
    rule = make_policy(client, name="Учёт " + mark, condition="any", value=str(uuid4()), department=department, severity="high", create_incident=False)
    assert client.post("/api/v1/policies/" + rule["id"] + "/status", json={"status": "active"}).status_code == 200
    account = f"volume.{mark}"
    try:
        send(client, headers, account, count=20)
        one = people(client, q=account)["items"][0]
        # 20 matches of high severity would be 160 points: the cap keeps them at 100, a rule that only registers cannot
        # outweigh incidents by volume.
        assert (one["matches"], one["matches_by_severity"], one["incidents"]) == (20, {"high": 20}, 0)
        assert (one["score_matches"], one["score"], one["level"]) == (100, 100, "high")
    finally:
        client.post("/api/v1/policies/" + rule["id"] + "/status", json={"status": "paused"})
