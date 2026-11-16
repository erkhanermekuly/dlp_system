"""Live control (the «Контроль» page).

The officer puts a computer under control with a reason and watches its screen as it is now. The agent keeps
one request open and is woken the moment somebody starts watching; it sends pictures only while somebody
watches, and the server keeps only the newest one in memory. Every step leaves a signed audit record."""

import base64
import threading
import time
from uuid import uuid4

import pytest
from sqlalchemy import text

from harness import TestClient, hook
from test_system import app, client, make_agent  # noqa: F401
from test_watch import jpeg, moment, staff  # noqa: F401
from app.database import Session

REASON = "Проверка сообщения о передаче персональных данных"


@pytest.fixture
def ready(staff):
    return staff


def live_agent(c, capabilities=("live.screen", "watch.screen"), version="0.7.0"):
    identity, headers, _ = make_agent(c, "Dept-" + uuid4().hex[:8])
    r = c.post(
        "/api/v1/agents/heartbeat",
        headers=headers,
        json={"username": "KAZTBU\\a.ivanov", "capabilities": list(capabilities), "agent_version": version},
    )
    assert r.status_code == 200, r.text
    return identity["endpoint_id"], headers


def send(c, headers, state="streaming", image=None, title="Ведомость.xlsx — Excel"):
    data = {"state": state, "captured_at": moment(), "process": "excel.exe", "window_title": title, "width": "1600", "height": "900", "monitors": "1"}
    files = {"frame": ("frame.jpg", image, "image/jpeg")} if image is not None else None
    return c.post("/api/v1/agents/live-frame", headers=headers, data=data, files=files)


def audited(action, target):
    with Session() as db:
        return db.execute(text("SELECT count(*) FROM audit_log WHERE action=:a AND target=:t"), {"a": action, "t": target}).scalar()


def row_of(officer, endpoint_id):
    listed = officer.get("/api/v1/control")
    assert listed.status_code == 200, listed.text
    return next(e for e in listed.json()["endpoints"] if e["id"] == endpoint_id)


def test_watching_needs_no_document(client, staff):
    """Decision of the project owner (16 Nov 2026): a computer is watched without any document entered first."""
    endpoint_id, _ = live_agent(client)
    with Session() as db:
        db.execute(text("DELETE FROM settings WHERE \"key\"='watch_procedure'"))
        db.commit()
    overview = staff["first"].get("/api/v1/control").json()
    assert "procedure_ready" not in overview and overview["show_indicator"] is True
    assert staff["first"].put(f"/api/v1/control/endpoints/{endpoint_id}", json={"reason": REASON}).status_code == 200
    r = staff["first"].post(f"/api/v1/control/endpoints/{endpoint_id}/view", json={"reason": REASON})
    assert r.status_code == 201, r.text
    assert staff["first"].post(f"/api/v1/control/views/{r.json()['view_id']}/end").status_code == 200


def test_watching_a_computer_live(client, ready):
    officer, other = ready["first"], ready["second"]
    endpoint_id, headers = live_agent(client)
    # Nobody watches: the agent hears so, and a picture it sends is not kept.
    r = client.get("/api/v1/agents/live?wait=0", headers=headers)
    assert r.status_code == 200 and r.json()["watching"] is False and r.json()["show_indicator"] is True
    assert send(client, headers, image=jpeg()).json()["watching"] is False
    # Watching needs the computer under control, and both need a reason.
    assert officer.post(f"/api/v1/control/endpoints/{endpoint_id}/view", json={"reason": REASON}).status_code == 409
    assert officer.put(f"/api/v1/control/endpoints/{endpoint_id}", json={"reason": "надо"}).status_code == 422
    r = officer.put(f"/api/v1/control/endpoints/{endpoint_id}", json={"reason": REASON})
    assert r.status_code == 200, r.text
    row = row_of(officer, endpoint_id)
    assert row["controlled"] and row["comment"] == REASON and row["added_by"] == officer.username and row["capable"] and row["watchers"] == 0
    assert row["agent_ready"] is True  # it asked for work a moment ago
    assert audited("live.control_on", endpoint_id) == 1

    # The agent waits; starting a viewing wakes it at once.
    woken = {}

    def wait_for_work():
        with TestClient(app) as agent:
            started = time.monotonic()
            woken["answer"] = agent.get("/api/v1/agents/live?wait=20", headers=headers).json()
            woken["after"] = time.monotonic() - started

    waiter = threading.Thread(target=wait_for_work)
    waiter.start()
    time.sleep(0.5)
    # While the agent waits it holds no database connection: the console keeps working.
    started = time.monotonic()
    assert officer.get("/api/v1/control").status_code == 200
    assert time.monotonic() - started < 2
    r = officer.post(f"/api/v1/control/endpoints/{endpoint_id}/view", json={"reason": REASON})
    assert r.status_code == 201, r.text
    view = r.json()["view_id"]
    waiter.join(10)
    assert woken["answer"]["watching"] is True and woken["after"] < 5, woken
    assert audited("live.view_started", endpoint_id) == 1
    assert row_of(officer, endpoint_id)["watchers"] == 1

    # A picture goes from the agent to the viewer as it is.
    picture = jpeg(9000)
    assert send(client, headers, image=picture).json()["watching"] is True
    shown = officer.get(f"/api/v1/control/views/{view}/frame?after=0").json()
    assert shown["state"] == "streaming" and base64.b64decode(shown["image"]) == picture
    assert shown["title"] == "Ведомость.xlsx — Excel" and shown["process"] == "excel.exe" and shown["seq"] > 0
    # Another officer cannot follow this viewing.
    assert other.get(f"/api/v1/control/views/{view}/frame?after=0").status_code == 404

    # The viewer waits for the next picture and gets it the moment it arrives.
    later = {}

    def next_picture():
        later["answer"] = officer.get(f"/api/v1/control/views/{view}/frame?after={shown['seq']}").json()

    follower = threading.Thread(target=next_picture)
    follower.start()
    time.sleep(0.5)
    assert send(client, headers, state="locked", image=jpeg()).json()["watching"] is True
    follower.join(10)
    assert later["answer"]["state"] == "locked" and later["answer"]["image"] == "", later  # a locked screen shows nothing

    # A picture that is not a JPEG, a streaming state without a picture: refused.
    assert send(client, headers, image=b"GIF89a....").status_code == 422
    assert send(client, headers, image=None).status_code == 422

    # The officer stops: the agent hears so with its next picture and the viewing is gone.
    r = officer.post(f"/api/v1/control/views/{view}/end")
    assert r.status_code == 200 and r.json()["ended"] is True
    assert send(client, headers, image=jpeg()).json()["watching"] is False
    assert officer.get(f"/api/v1/control/views/{view}/frame?after=0").status_code == 404
    assert audited("live.view_ended", endpoint_id) == 1
    assert client.get("/api/v1/agents/live?wait=0", headers=headers).json()["watching"] is False


def test_taking_a_computer_off_control_ends_its_viewings(client, ready):
    officer = ready["first"]
    endpoint_id, headers = live_agent(client)
    assert officer.put(f"/api/v1/control/endpoints/{endpoint_id}", json={"reason": REASON}).status_code == 200
    view = officer.post(f"/api/v1/control/endpoints/{endpoint_id}/view", json={"reason": REASON}).json()["view_id"]
    assert send(client, headers, image=jpeg()).json()["watching"] is True
    r = officer.delete(f"/api/v1/control/endpoints/{endpoint_id}")
    assert r.status_code == 200 and r.json()["controlled"] is False
    assert officer.get(f"/api/v1/control/views/{view}/frame?after=0").status_code == 404
    assert send(client, headers, image=jpeg()).json()["watching"] is False
    assert not row_of(officer, endpoint_id)["controlled"]
    assert audited("live.control_off", endpoint_id) == 1 and audited("live.view_ended", endpoint_id) == 1
    assert officer.post(f"/api/v1/control/endpoints/{endpoint_id}/view", json={"reason": REASON}).status_code == 409


def test_a_closed_page_ends_the_viewing(client, ready):
    officer = ready["first"]
    endpoint_id, headers = live_agent(client)
    assert officer.put(f"/api/v1/control/endpoints/{endpoint_id}", json={"reason": REASON}).status_code == 200
    view = officer.post(f"/api/v1/control/endpoints/{endpoint_id}/view", json={"reason": REASON}).json()["view_id"]
    assert hook("live-sweep", {"after_seconds": 0})["ended"] == 0
    assert hook("live-sweep", {"after_seconds": 31})["ended"] >= 1
    assert officer.get(f"/api/v1/control/views/{view}/frame?after=0").status_code == 404
    assert send(client, headers, image=jpeg()).json()["watching"] is False
    with Session() as db:
        details = db.execute(text("SELECT details FROM audit_log WHERE action='live.view_ended' AND target=:t"), {"t": endpoint_id}).scalar()
    assert "abandoned" in str(details)


def test_an_agent_that_cannot_show_its_screen_yet(client, ready):
    """An old agent does not stop the viewing: the viewer is told to run a new agent, and the picture comes by
    itself once the new agent of that computer connects."""
    officer = ready["first"]
    endpoint_id, headers = live_agent(client, capabilities=("usb.audit",), version="0.6.0")
    assert officer.put(f"/api/v1/control/endpoints/{endpoint_id}", json={"reason": REASON}).status_code == 200
    assert row_of(officer, endpoint_id)["capable"] is False
    r = officer.post(f"/api/v1/control/endpoints/{endpoint_id}/view", json={"reason": REASON})
    assert r.status_code == 201, r.text
    view = r.json()["view_id"]
    frame = officer.get(f"/api/v1/control/views/{view}/frame?after=0").json()
    assert frame["state"] == "agent_outdated" and frame["agent_version"] == "0.6.0" and frame["image"] == "", frame
    # The agent 0.7.0 of the same computer starts: it reports the capability and finds the viewing waiting for it.
    r = client.post("/api/v1/agents/heartbeat", headers=headers, json={"username": "KAZTBU\\a.ivanov", "capabilities": ["live.screen"], "agent_version": "0.7.0"})
    assert r.status_code == 200, r.text
    assert client.get("/api/v1/agents/live?wait=0", headers=headers).json()["watching"] is True
    picture = jpeg(5000)
    assert send(client, headers, image=picture).json()["watching"] is True
    shown = officer.get(f"/api/v1/control/views/{view}/frame?after={frame['seq']}").json()
    assert shown["state"] == "streaming" and base64.b64decode(shown["image"]) == picture
    assert officer.post(f"/api/v1/control/views/{view}/end").status_code == 200
    # A new agent that does not report the capability (a service not running as the system account).
    endpoint_id, _ = live_agent(client, capabilities=("usb.audit",), version="0.7.0")
    assert officer.put(f"/api/v1/control/endpoints/{endpoint_id}", json={"reason": REASON}).status_code == 200
    view = officer.post(f"/api/v1/control/endpoints/{endpoint_id}/view", json={"reason": REASON}).json()["view_id"]
    assert officer.get(f"/api/v1/control/views/{view}/frame?after=0").json()["state"] == "no_live"
    assert officer.post(f"/api/v1/control/views/{view}/end").status_code == 200


def test_settings_reach_a_viewing_in_progress(client, ready):
    """The indicator and the exclusions changed during a viewing reach the agent with its next picture, and an agent
    that starts watching gets the settings in force at that moment, not the ones from the start of its wait."""
    officer = ready["first"]
    endpoint_id, headers = live_agent(client)
    assert officer.put(f"/api/v1/control/endpoints/{endpoint_id}", json={"reason": REASON}).status_code == 200
    view = officer.post(f"/api/v1/control/endpoints/{endpoint_id}/view", json={"reason": REASON}).json()["view_id"]
    offer = client.get("/api/v1/agents/live?wait=0", headers=headers).json()
    assert offer["watching"] is True
    r = officer.put("/api/v1/watch/procedure", json={"show_indicator": False, "interval_seconds": 15, "exclusions": {"processes": ["keepass.exe"], "titles": []}})
    assert r.status_code == 200, r.text
    answer = send(client, headers, image=jpeg()).json()
    assert answer["watching"] is True and answer["show_indicator"] is False and answer["exclusions"]["processes"] == ["keepass.exe"], answer
    assert client.get("/api/v1/agents/live?wait=0", headers=headers).json()["exclusions"]["processes"] == ["keepass.exe"]
    assert officer.put("/api/v1/watch/procedure", json={"show_indicator": True, "interval_seconds": 15}).status_code == 200
    assert officer.post(f"/api/v1/control/views/{view}/end").status_code == 200


def test_a_viewing_ends_when_its_computer_leaves_control_or_is_switched_off(client, ready):
    """Whatever ends the right to watch also ends a viewing in progress, with its record, at the next picture asked."""
    officer = ready["first"]
    for how in ("disabled", "unregistered"):
        endpoint_id, headers = live_agent(client)
        assert officer.put(f"/api/v1/control/endpoints/{endpoint_id}", json={"reason": REASON}).status_code == 200
        view = officer.post(f"/api/v1/control/endpoints/{endpoint_id}/view", json={"reason": REASON}).json()["view_id"]
        if how == "disabled":
            assert client.patch(f"/api/v1/endpoints/{endpoint_id}", json={"enabled": False}).status_code == 200
        else:
            assert client.post(f"/api/v1/endpoints/{endpoint_id}/unregister", json={"reason": "Компьютер списан"}).status_code == 200
        assert officer.get(f"/api/v1/control/views/{view}/frame?after=0").status_code == 404
        with Session() as db:
            details = db.execute(text("SELECT details FROM audit_log WHERE action='live.view_ended' AND target=:t"), {"t": endpoint_id}).scalars().all()
        assert len(details) == 1 and how in str(details[0]), details
        # Ended once: the stop button afterwards finds nothing to end.
        assert officer.post(f"/api/v1/control/views/{view}/end").status_code == 404


def test_a_disabled_or_unregistered_computer(client, ready):
    officer = ready["first"]
    endpoint_id, headers = live_agent(client)
    # Switched off by the administrator: the server does not talk to its agent, so it is not put under control.
    assert client.patch(f"/api/v1/endpoints/{endpoint_id}", json={"enabled": False}).status_code == 200
    assert row_of(officer, endpoint_id)["status"] == "disabled"
    r = officer.put(f"/api/v1/control/endpoints/{endpoint_id}", json={"reason": REASON})
    assert r.status_code == 409 and "Устройства" in r.json()["detail"], r.text
    assert client.patch(f"/api/v1/endpoints/{endpoint_id}", json={"enabled": True}).status_code == 200
    assert officer.put(f"/api/v1/control/endpoints/{endpoint_id}", json={"reason": REASON}).status_code == 200
    # Switched off while under control: watching is refused too.
    assert client.patch(f"/api/v1/endpoints/{endpoint_id}", json={"enabled": False}).status_code == 200
    r = officer.post(f"/api/v1/control/endpoints/{endpoint_id}/view", json={"reason": REASON})
    assert r.status_code == 409 and "отключён" in r.json()["detail"], r.text
    assert client.patch(f"/api/v1/endpoints/{endpoint_id}", json={"enabled": True}).status_code == 200
    # A revoked registration leaves the list and is counted.
    before = officer.get("/api/v1/control").json()["unregistered"]
    assert client.post(f"/api/v1/endpoints/{endpoint_id}/unregister", json={"reason": "Компьютер списан"}).status_code == 200
    listed = officer.get("/api/v1/control").json()
    assert endpoint_id not in [e["id"] for e in listed["endpoints"]] and listed["unregistered"] == before + 1


def test_an_agent_on_line_without_its_live_channel_is_connecting(client, ready):
    """Right after a server restart the agent's heartbeats are fresh but its live channel is not open yet: the viewer
    is told that the agent is connecting, not that the computer is off."""
    officer = ready["first"]
    endpoint_id, _ = live_agent(client)
    assert officer.put(f"/api/v1/control/endpoints/{endpoint_id}", json={"reason": REASON}).status_code == 200
    view = officer.post(f"/api/v1/control/endpoints/{endpoint_id}/view", json={"reason": REASON}).json()["view_id"]
    frame = officer.get(f"/api/v1/control/views/{view}/frame?after=0").json()
    assert frame["state"] == "channel_pending" and frame["online"] is True and frame["image"] == "", frame
    assert officer.post(f"/api/v1/control/views/{view}/end").status_code == 200
