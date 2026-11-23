"""Monitoring of the installation itself (ТЗ 2.1, DP-06): room on the disks, how long events take to arrive,
outbound recipients that stopped taking data, the isolated parsers; as alerts in the console and as metrics."""
import os
import re
from datetime import datetime, timedelta, timezone
from uuid import uuid4

from sqlalchemy import text

import harness
from test_system import client, make_agent  # noqa: F401
from app.database import Session

TOKEN = "test-metrics-token-dp06"


def run_monitor():
    return harness.hook("monitor-evaluate", {})


def active(c, kind):
    return c.get("/api/v1/operations/alerts", params={"kind": kind, "status": "active"}).json()["items"]


def metrics(c, monkeypatch):
    monkeypatch.setenv("DLP_METRICS_TOKEN", TOKEN)
    r = c.get("/api/v1/metrics/prometheus", headers={"Authorization": "Bearer " + TOKEN})
    assert r.status_code == 200, r.text
    return r.text


def config(c, **changes):
    current = c.get("/api/v1/operations/monitor-config").json()
    return c.put("/api/v1/operations/monitor-config", json=current | changes)


def test_disk_space_metric_and_alert_follow_the_threshold(client, monkeypatch):
    assert config(client, disk_free_percent=0).status_code == 422
    assert config(client, event_delay_seconds=10).status_code == 422
    text_ = metrics(client, monkeypatch)
    free = {m[0]: int(m[1]) for m in re.findall(r'^dlp_disk_free_bytes\{path="(.*)"\} (\d+)$', text_, re.M)}
    size = {m[0]: int(m[1]) for m in re.findall(r'^dlp_disk_size_bytes\{path="(.*)"\} (\d+)$', text_, re.M)}
    assert free and free.keys() == size.keys() and all(0 <= free[p] <= size[p] for p in free), text_
    for line in ('dlp_event_delay_seconds{quantile="0.5"}', 'dlp_event_delay_seconds{quantile="0.95"}', "dlp_events_received_recent", "dlp_recipients_failing"):
        assert line in text_
    assert "dlp_parsers_up" not in text_  # the parsers are child processes here, not a service of their own
    try:
        # A threshold above every disk opens one alert per file system; a threshold below every disk closes them.
        assert config(client, disk_free_percent=50).status_code == 200
        run_monitor()
        low = [p for p in free if free[p] * 100 < 50 * size[p]]
        alerts = active(client, "disk_low")
        assert len(alerts) == len(low), (alerts, free, size)
        for alert in alerts:
            assert alert["severity"] == "high" and alert["details"]["threshold_percent"] == 50 and alert["details"]["paths"]
        assert config(client, disk_free_percent=1).status_code == 200
        run_monitor()
        assert active(client, "disk_low") == []
    finally:
        assert config(client, disk_free_percent=10).status_code == 200


def test_a_revoked_registration_is_no_agent_without_contact(client, monkeypatch):
    """A computer whose registration was revoked stays in the registry, enabled and with its last contact, for the
    history. It is no agent that went silent: dlp_endpoints_offline (and the DlpAgentsOffline alert built on it) leaves
    it out, as the monitor and the registry do."""
    previous = client.get("/api/v1/operations/monitor-config").json()["offline_seconds"]
    # A day of silence before a computer counts as offline: no agent of the other scenarios crosses the line while this
    # one runs, so the metric changes only by what the scenario does.
    assert config(client, offline_seconds=86400).status_code == 200
    try:
        identity, _, _ = make_agent(client, "Revoked " + uuid4().hex[:6])
        with Session() as db:
            db.execute(text("UPDATE endpoints SET last_seen='2001-01-01T00:00:00.000000+00:00' WHERE id=:id"), {"id": identity["endpoint_id"]})
            db.commit()

        def offline():
            return int(re.search(r"^dlp_endpoints_offline (\d+)$", metrics(client, monkeypatch), re.M).group(1))

        silent = offline()
        r = client.post("/api/v1/endpoints/" + identity["endpoint_id"] + "/unregister", json={"reason": "Компьютер списан"})
        assert r.status_code == 200, r.text
        assert offline() == silent - 1
    finally:
        assert config(client, offline_seconds=previous).status_code == 200


def test_recipient_that_stopped_taking_data_raises_an_alert(client, monkeypatch):
    r = client.post("/api/v1/outbound", json={"name": "SIEM " + uuid4().hex[:4], "kind": "syslog", "min_severity": "low",
                                              "settings": {"address": "127.0.0.1:9", "protocol": "udp", "format": "cef"}, "streams": ["audit"]})
    assert r.status_code == 201, r.text
    target = r.json()["id"]
    stamp = lambda moment: moment.isoformat(timespec="microseconds")
    now = datetime.now(timezone.utc)
    try:
        with Session() as db:
            db.execute(text("UPDATE outbound_targets SET created_at=:created, last_ok_at=:ok, last_error=:error, last_error_at=:failed WHERE id=:id"),
                       {"created": stamp(now - timedelta(days=2)), "ok": stamp(now - timedelta(hours=1)), "error": "connection refused",
                        "failed": stamp(now - timedelta(seconds=30)), "id": target})
            db.commit()
        run_monitor()
        alerts = [a for a in active(client, "recipient_failing") if a["details"]["recipient_id"] == target]
        assert len(alerts) == 1 and alerts[0]["severity"] == "high" and alerts[0]["details"]["last_error"] == "connection refused"
        assert int(re.search(r"^dlp_recipients_failing (\d+)$", metrics(client, monkeypatch), re.M).group(1)) >= 1
        with Session() as db:  # delivered again
            db.execute(text("UPDATE outbound_targets SET last_ok_at=:ok WHERE id=:id"), {"ok": stamp(datetime.now(timezone.utc)), "id": target})
            db.commit()
        run_monitor()
        assert not [a for a in active(client, "recipient_failing") if a["details"]["recipient_id"] == target]
    finally:
        with Session() as db:
            db.execute(text("DELETE FROM outbound_targets WHERE id=:id"), {"id": target})
            db.commit()


def test_parsers_that_do_not_answer_raise_an_alert(client, monkeypatch, tmp_path):
    # The server is told to hand documents to a socket nobody listens on: the document stays "not inspected",
    # and the monitor reports the parsers as unavailable until the server reads documents itself again.
    monkeypatch.setenv("DLP_INSPECT_SOCKET", str(tmp_path / "nobody.sock"))
    r = client.post("/api/v1/inspection", files={"file": ("письмо.txt", "ИИН 900515300018".encode(), "text/plain")})
    assert r.status_code == 200, r.text
    assert r.json()["status"] == "not_inspected"
    assert "dlp_parsers_up 0" in metrics(client, monkeypatch)
    run_monitor()
    alerts = active(client, "parsers_unavailable")
    assert len(alerts) == 1 and alerts[0]["details"]["socket"].endswith("nobody.sock")
    monkeypatch.delenv("DLP_INSPECT_SOCKET")
    run_monitor()
    assert active(client, "parsers_unavailable") == []
    r = client.post("/api/v1/inspection", files={"file": ("письмо.txt", "ИИН 900515300018".encode(), "text/plain")})
    assert r.json()["status"] == "inspected"
