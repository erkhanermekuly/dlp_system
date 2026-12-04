"""The list of incidents is paged and counted by the server. The console used to load the newest 500 and filter them
itself: an open incident older than those 500 was in no view and in no count, on the incidents page, the overview and
the counter of the navigation."""

from datetime import datetime, timedelta, timezone
from uuid import uuid4

from sqlalchemy import text

from app.database import Incident, write_session
from test_enterprise import incident
from test_system import client  # noqa: F401


def stamp(moment):
    return moment.astimezone(timezone.utc).isoformat(timespec="microseconds")


def test_the_views_of_the_incident_list_are_paged_and_counted_by_the_server(client):
    old = incident(client)  # open, made by an event
    marker = uuid4().hex[:8]
    # Older than anything else of the run, so that the newest incidents of the other scenarios stay in front; the open
    # one older still, behind 520 closed ones.
    long_ago = datetime(2020, 3, 1, tzinfo=timezone.utc)
    with write_session() as session:
        row = session.get(Incident, old["id"])
        before = row.created_at
        row.created_at = stamp(long_ago - timedelta(days=1))
        for n in range(520):
            moment = stamp(long_ago + timedelta(minutes=n))
            session.add(Incident(number=f"PG-{marker}-{n:04d}", title=f"Закрытый {marker} {n}", endpoint_id=old["endpoint_id"], policy_id=old["policy_id"],
                                 severity="low", status="closed", created_at=moment, updated_at=moment, event_ids=[], history=[]))
        session.commit()
    try:
        # The list of the first releases stays: the newest 500, and the number of all in a header.
        legacy = client.get("/api/v1/incidents")
        assert legacy.status_code == 200 and isinstance(legacy.json(), list) and len(legacy.json()) == 500, legacy.text[:300]
        assert int(legacy.headers["X-Total-Count"]) >= 521
        assert old["id"] not in [row["id"] for row in legacy.json()]

        # The pages of the view of open incidents hold the old one (the oldest, so on the last page when other scenarios
        # left open incidents of their own); the counts are those of the database.
        page = client.get("/api/v1/incidents", params={"view": "open", "limit": 50}).json()
        assert page["total"] == page["counts"]["open"] and page["counts"]["all"] >= 521 and page["limit"] == 50
        assert page["counts"]["unassigned"] <= page["counts"]["open"] and page["counts"]["mine"] <= page["counts"]["open"]
        opened = []
        for offset in range(0, page["counts"]["open"], 50):
            items = client.get("/api/v1/incidents", params={"view": "open", "limit": 50, "offset": offset}).json()["items"]
            assert all(row["status"] not in ("closed", "false_positive") for row in items)
            opened += [row["id"] for row in items]
        assert old["id"] in opened and len(opened) == len(set(opened)) == page["counts"]["open"], page["counts"]

        # The pages of all incidents follow one another without a gap or a repeat.
        seen = []
        for offset in range(0, page["counts"]["all"], 200):
            seen += [row["id"] for row in client.get("/api/v1/incidents", params={"view": "all", "limit": 200, "offset": offset}).json()["items"]]
        assert len(seen) == len(set(seen)) == page["counts"]["all"]

        # A search narrows the list and every count.
        narrow = client.get("/api/v1/incidents", params={"q": marker, "limit": 10, "offset": 510}).json()
        assert narrow["counts"]["all"] == 520 and narrow["counts"]["open"] == 0 and len(narrow["items"]) == 10, narrow["counts"]

        # The filter «Устройство» of the console: the list of one computer holds its incidents only, and so does its export.
        own = client.get("/api/v1/incidents", params={"q": marker, "endpoint_id": old["endpoint_id"], "limit": 10}).json()
        assert own["counts"]["all"] == 520 and all(row["endpoint_id"] == old["endpoint_id"] for row in own["items"]), own["counts"]
        stranger = str(uuid4())
        other = client.get("/api/v1/incidents", params={"q": marker, "endpoint_id": stranger, "limit": 10}).json()
        assert other["counts"]["all"] == 0 and other["items"] == [], other["counts"]
        assert marker in client.get("/api/v1/reports/incidents.csv", params={"endpoint_id": old["endpoint_id"]}).text
        assert marker not in client.get("/api/v1/reports/incidents.csv", params={"endpoint_id": stranger}).text

        # The incident the person takes moves from «without an assignee» to «mine».
        me = client.get("/api/v1/auth/me").json()
        taken = client.post(f"/api/v1/incidents/{old['id']}/actions", json={"status": "assigned", "assignee": me["name"], "comment": "Взято в работу"})
        assert taken.status_code == 200, taken.text
        mine = client.get("/api/v1/incidents", params={"view": "mine", "limit": 500}).json()
        assert old["id"] in [row["id"] for row in mine["items"]] and mine["total"] == mine["counts"]["mine"]
        unassigned = client.get("/api/v1/incidents", params={"view": "unassigned", "limit": 500}).json()
        assert old["id"] not in [row["id"] for row in unassigned["items"]]

        assert client.get("/api/v1/incidents", params={"view": "nonsense"}).status_code == 422
        assert client.get("/api/v1/incidents", params={"limit": "many"}).status_code == 422
    finally:
        with write_session() as session:
            # Every incident may have a line in the journal of events and incidents: the lines go first.
            session.execute(text("DELETE FROM incident_journal WHERE incident_id IN (SELECT id FROM incidents WHERE number LIKE :number)"),
                            {"number": f"PG-{marker}-%"})
            session.query(Incident).filter(Incident.number.like(f"PG-{marker}-%")).delete(synchronize_session=False)
            session.get(Incident, old["id"]).created_at = before
            session.commit()
