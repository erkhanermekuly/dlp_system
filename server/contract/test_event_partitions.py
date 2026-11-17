"""The table of events partitioned by time (РўР— 2.1, DT-01).

On PostgreSQL retention drops whole months; events linked to an incident are В«heldВ» in a partition never dropped.
On SQLite (the local installation) there are no partitions, but the events linked to an incident are marked the same
way and retention deletes rows as before.
"""

import os
from uuid import uuid4

from sqlalchemy import text

from app.database import Session, now
from test_system import client, make_agent, make_policy  # noqa: F401

POSTGRES = bool(os.getenv("DLP_TEST_DATABASE_URL"))


def event(**details):
    return {"event_id": str(uuid4()), "event_type": "file.inspected", "occurred_at": now(),
            "details": {"path": "C:\\Users\\a\\x.docx", "inspection_status": "inspected", "classifications": [{"id": "kz_iin", "count": 3}],
                        "local_rule_matches": [], "rule_errors": [], "enforcement_status": "audit"} | details}


def test_events_linked_to_an_incident_are_held(client):
    department = "Partitions " + uuid4().hex[:6]
    identity, headers, _ = make_agent(client, department=department)
    rule = make_policy(client, name="РРРќ РІ С„Р°Р№Р»Р°С… " + uuid4().hex[:6], channel="file", condition="classifier", value="kz_iin", mode="alert",
                       inspect_content=True, location="any", department=department, create_incident=True, severity="high")
    assert client.post("/api/v1/policies/" + rule["id"] + "/status", json={"status": "active"}).status_code == 200
    try:
        linked = event()
        plain = event(classifications=[])
        assert client.post("/api/v1/agents/events:batch", headers=headers, json={"events": [linked, plain]}).status_code == 200
        with Session() as db:
            held = dict(db.execute(text("SELECT id, held FROM dlp_events WHERE id IN (:a, :b)"), {"a": linked["event_id"], "b": plain["event_id"]}).all())
        assert bool(held[linked["event_id"]]) is True and bool(held[plain["event_id"]]) is False, held
        if not POSTGRES:
            return
        with Session() as db:
            # The table is partitioned: held events in their own partition, the others in the month they came.
            assert db.execute(text("SELECT count(*) FROM pg_partitioned_table p JOIN pg_class c ON c.oid = p.partrelid WHERE c.relname = 'dlp_events'")).scalar() == 1
            where = dict(db.execute(text("SELECT id, tableoid::regclass::text FROM dlp_events WHERE id IN (:a, :b)"), {"a": linked["event_id"], "b": plain["event_id"]}).all())
            assert where[linked["event_id"]] == "dlp_events_held", where
            assert where[plain["event_id"]].startswith("dlp_events_free_2"), where
            # An old month with one event that is held and one that is not.
            db.execute(text("CREATE TABLE IF NOT EXISTS dlp_events_free_2020_01 PARTITION OF dlp_events_free FOR VALUES FROM ('2020-01-01') TO ('2020-02-01')"))
            for held_flag in (False, True):
                db.execute(text("INSERT INTO dlp_events (id, endpoint_id, event_type, occurred_at, received_at, username, severity, outcome, details, matches, held) "
                                "VALUES (:id, :endpoint, 'file.created', '2020-01-15T10:00:00.000000+00:00', '2020-01-15T10:00:00.000000+00:00', '', 'low', 'logged', '{}', '[]', :held)"),
                           {"id": ("held-" if held_flag else "old-") + uuid4().hex[:20], "endpoint": identity["endpoint_id"], "held": held_flag})
            db.commit()
        r = client.post("/api/v1/settings/retention/purge", json={"confirmation": "DELETE_EXPIRED_DATA"})
        assert r.status_code == 200, r.text
        with Session() as db:
            months = [name for (name,) in db.execute(text("SELECT c.relname FROM pg_inherits i JOIN pg_class c ON c.oid = i.inhrelid JOIN pg_class p ON p.oid = i.inhparent WHERE p.relname = 'dlp_events_free'")).all()]
            assert "dlp_events_free_2020_01" not in months, months
            assert any(name.startswith("dlp_events_free_2") for name in months), months
            assert db.execute(text("SELECT count(*) FROM dlp_events WHERE received_at LIKE '2020-01%' AND held")).scalar() >= 1
            assert db.execute(text("SELECT count(*) FROM dlp_events WHERE received_at LIKE '2020-01%' AND NOT held")).scalar() == 0
            # Events of now are not touched.
            assert db.execute(text("SELECT count(*) FROM dlp_events WHERE id IN (:a, :b)"), {"a": linked["event_id"], "b": plain["event_id"]}).scalar() == 2
    finally:
        client.post("/api/v1/policies/" + rule["id"] + "/status", json={"status": "archived"})
