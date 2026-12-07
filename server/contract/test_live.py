"""Live control (the «Контроль» page).

The officer puts a computer under control with a reason and watches its screen as it is now. The agent keeps
one request open and is woken the moment somebody starts watching; it sends pictures only while somebody
watches, and the server keeps only the newest one in memory. Every step leaves a signed audit record."""

import base64
from datetime import datetime, timedelta
import threading
import time
from uuid import uuid4

import pytest
from sqlalchemy import text

import harness
from harness import TestClient, hook
from test_system import app, client, make_agent  # noqa: F401
from test_enterprise import login, user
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


# ---------- recording a viewing («Записать видео») ----------


def recorded_files(recording_id):
    folder = harness.WORK / "data" / "recordings" / "live" / recording_id
    return sorted(folder.glob("*.bin")) if folder.exists() else []


def watching(officer, c):
    endpoint_id, headers = live_agent(c)
    assert officer.put(f"/api/v1/control/endpoints/{endpoint_id}", json={"reason": REASON}).status_code == 200
    r = officer.post(f"/api/v1/control/endpoints/{endpoint_id}/view", json={"reason": REASON})
    assert r.status_code == 201, r.text
    return endpoint_id, headers, r.json()["view_id"]


def recording_of(officer, endpoint_id, recording_id):
    listed = officer.get("/api/v1/control/recordings", params={"endpoint_id": endpoint_id})
    assert listed.status_code == 200, listed.text
    return next((item for item in listed.json()["items"] if item["id"] == recording_id), None)


def test_recording_a_viewing(client, ready):
    """The officer records what is shown: the live view goes on, and every picture is also kept, sealed."""
    officer, other = ready["first"], ready["second"]
    endpoint_id, headers, view = watching(officer, client)
    answer = send(client, headers, image=jpeg()).json()
    assert answer["watching"] is True and answer["recording"] is False
    # Only the officer's own viewing can be recorded; there is nothing to stop yet.
    assert other.post(f"/api/v1/control/views/{view}/recording").status_code == 404
    assert officer.delete(f"/api/v1/control/views/{view}/recording").status_code == 409
    r = officer.post(f"/api/v1/control/views/{view}/recording")
    assert r.status_code == 201, r.text
    recording, started = r.json()["recording_id"], r.json()["started_at"]
    assert r.json()["keep_days"] == 180 and r.json()["expires_at"][:10] == moment(days=180)[:10]
    assert officer.post(f"/api/v1/control/views/{view}/recording").status_code == 409
    assert audited("live.recording_started", endpoint_id) == 1
    assert started

    def overview_of_recording(who):
        return next(item for item in who.get("/api/v1/control").json()["endpoints"] if item["id"] == endpoint_id)

    # A picture from before the recording does not yet confirm capture.
    status = overview_of_recording(officer)
    assert status["recording"] is True and status["recording_state"] == "connecting", status

    # The live view and the recording go on together.
    first, second = jpeg(5000), jpeg(6000)
    answer = send(client, headers, image=first).json()
    assert answer["watching"] is True and answer["recording"] is True
    status = overview_of_recording(other)
    assert status["recording"] is True and status["recording_state"] == "streaming", status
    shown = officer.get(f"/api/v1/control/views/{view}/frame?after=0").json()
    assert base64.b64decode(shown["image"]) == first and shown["recording"]["id"] == recording
    send(client, headers, image=first)  # the same picture again: kept once
    send(client, headers, image=second)
    send(client, headers, state="locked", image=jpeg())  # a state: its picture is dropped, it is kept without a file
    assert overview_of_recording(officer)["recording_state"] == "locked"
    send(client, headers, image=second, title="Почта — Xatbox")  # the same picture in another window: kept

    # Stopping the recording leaves the viewing going; nothing more is kept.
    r = officer.delete(f"/api/v1/control/views/{view}/recording")
    assert r.status_code == 200 and r.json()["recording_id"] == recording, r.text
    answer = send(client, headers, image=jpeg()).json()
    assert answer["watching"] is True and answer["recording"] is False
    assert overview_of_recording(officer)["recording"] is False
    assert officer.get(f"/api/v1/control/views/{view}/frame?after=0").json()["recording"] is None
    assert audited("live.recording_stopped", endpoint_id) == 1

    item = recording_of(officer, endpoint_id, recording)
    assert item["frames"] == 4 and item["recording"] is False and item["ended_how"] == "stopped", item
    assert item["started_by"] == officer.username and item["reason"] == REASON and item["bytes"] == len(first) + 2 * len(second)
    detail = officer.get(f"/api/v1/control/recordings/{recording}")
    assert detail.status_code == 200, detail.text
    frames = detail.json()["frames"]
    assert [f["state"] for f in frames] == ["streaming", "streaming", "locked", "streaming"]
    assert [f["image"] for f in frames] == [True, True, False, True]
    assert frames[3]["title"] == "Почта — Xatbox" and frames[0]["process"] == "excel.exe"
    assert all(frames[i]["at_ms"] <= frames[i + 1]["at_ms"] for i in range(3))
    assert detail.json()["length_ms"] >= frames[-1]["at_ms"]
    assert audited("live.recording_opened", endpoint_id) == 1
    access = detail.json()["access"]
    assert detail.json()["access_expires_in"] == 7200

    def picture(seq, who=officer, given=access):
        return who.get(f"/api/v1/control/recordings/{recording}/frames/{seq}", params={"access": given} if given else None)

    # Every picture comes back as it was; a state has none.
    got = picture(frames[0]["seq"])
    assert got.status_code == 200 and got.headers["content-type"].startswith("image/jpeg") and got.content == first
    assert picture(frames[1]["seq"]).content == second
    assert picture(frames[2]["seq"]).status_code == 404

    # A picture is given only to an opening of the recording by the same officer: the audit log has every one.
    assert picture(frames[0]["seq"], given=None).status_code == 403
    assert picture(frames[0]["seq"], given=str(uuid4())).status_code == 403
    assert picture(frames[0]["seq"], who=other).status_code == 403
    theirs = other.get(f"/api/v1/control/recordings/{recording}").json()["access"]
    assert picture(frames[0]["seq"], who=other, given=theirs).content == first
    assert audited("live.recording_opened", endpoint_id) == 2
    # An opening gives the pictures for two hours; then the recording is opened again.
    with Session() as db:
        db.execute(text("UPDATE live_recording_access SET opened_at=:t WHERE id=:id"), {"t": moment(hours=-2, minutes=-1), "id": theirs})
        db.commit()
    assert picture(frames[0]["seq"], who=other, given=theirs).status_code == 403
    assert picture(frames[0]["seq"]).status_code == 200
    # On disk the pictures are sealed: three files, none of them readable as a picture.
    files = recorded_files(recording)
    assert len(files) == 3 and not any(f.read_bytes().startswith(b"\xff\xd8") for f in files)
    assert officer.post(f"/api/v1/control/views/{view}/end").status_code == 200
    # Without signing in, recordings are not given.
    with TestClient(app) as anonymous:
        assert anonymous.get("/api/v1/control/recordings").status_code == 401
        assert anonymous.get(f"/api/v1/control/recordings/{recording}/frames/{frames[0]['seq']}").status_code == 401
    assert officer.get(f"/api/v1/control/recordings/{uuid4()}").status_code == 404


@pytest.mark.parametrize("how", ["stopped", "control_off"])
def test_a_recording_ends_with_its_viewing(client, ready, how):
    """Explicitly stopping a viewing or taking a computer off control ends its recording."""
    officer = ready["first"]
    endpoint_id, headers, view = watching(officer, client)
    recording = officer.post(f"/api/v1/control/views/{view}/recording").json()["recording_id"]
    assert send(client, headers, image=jpeg()).json()["recording"] is True
    if how == "stopped":
        assert officer.post(f"/api/v1/control/views/{view}/end").status_code == 200
    else:
        assert officer.delete(f"/api/v1/control/endpoints/{endpoint_id}").status_code == 200
    item = recording_of(officer, endpoint_id, recording)
    assert item["recording"] is False and item["ended_how"] == how and item["frames"] == 1, item
    send(client, headers, image=jpeg())
    assert recording_of(officer, endpoint_id, recording)["frames"] == 1
    assert len(recorded_files(recording)) == 1


def test_a_recording_goes_on_after_the_officer_leaves(client, ready):
    """Browser departure ends plain views, and the recorded view keeps saving frames without viewer polling."""
    officer, other = ready["first"], ready["second"]
    endpoint_id, headers, view = watching(officer, client)
    _, plain_headers, plain = watching(officer, client)  # a viewing without a recording, for comparison
    recording = officer.post(f"/api/v1/control/views/{view}/recording").json()["recording_id"]
    first, second = jpeg(5000), jpeg(6000)
    send(client, headers, image=first)

    for browser_view, ended in ((view, False), (plain, True)):
        reply = officer.post(f"/api/v1/control/views/{browser_view}/end?leave=1")
        assert reply.status_code == 200 and reply.json()["ended"] is ended
    assert audited("live.view_ended", endpoint_id) == 0

    # Exceed the former 24-hour limit without making a request from the viewing page.
    hook("live-age", {"seconds": 25 * 3600})
    hook("live-sweep", {"after_seconds": 0})
    assert officer.get(f"/api/v1/control/views/{plain}/frame?after=0").status_code == 404
    assert send(client, plain_headers, image=jpeg()).json()["watching"] is False
    answer = send(client, headers, image=second).json()
    assert answer["watching"] is True and answer["recording"] is True
    assert recording_of(officer, endpoint_id, recording)["recording"] is True

    # The page of live control lists the officer's recorded viewing (and only to that officer).
    listed = officer.get("/api/v1/control").json()
    statuses = {item["id"]: item for item in listed["endpoints"]}
    assert statuses[endpoint_id]["recording"] is True and statuses[endpoint_id]["recording_state"] == "streaming"
    assert sum(item["recording"] for item in statuses.values()) == 1
    mine = [item for item in listed["recording_views"] if item["view_id"] == view]
    assert mine and mine[0]["endpoint_id"] == endpoint_id and mine[0]["hostname"] and mine[0]["username"] == "KAZTBU\\a.ivanov", listed["recording_views"]
    assert mine[0]["recording"]["id"] == recording and mine[0]["recording"]["started_at"]
    assert all(item["view_id"] != view for item in other.get("/api/v1/control").json()["recording_views"])

    # Back on the page: the newest picture, the recording going on, and it is stopped there.
    shown = officer.get(f"/api/v1/control/views/{view}/frame?after=0").json()
    assert base64.b64decode(shown["image"]) == second and shown["recording"]["id"] == recording
    assert officer.delete(f"/api/v1/control/views/{view}/recording").status_code == 200
    item = recording_of(officer, endpoint_id, recording)
    assert item["recording"] is False and item["ended_how"] == "stopped" and item["frames"] == 2, item
    assert all(item["view_id"] != view for item in officer.get("/api/v1/control").json()["recording_views"])

    # Without its recording the viewing is an ordinary one again: a page gone for half a minute ends it.
    hook("live-age", {"seconds": 60})
    assert officer.get(f"/api/v1/control/views/{view}/frame?after=0").status_code == 404
    hook("live-sweep", {"after_seconds": 0})


def test_signing_out_ends_only_ordinary_viewings_of_the_officer(client, ready):
    """The officer can sign in again and explicitly stop the same recording."""
    other = ready["second"]
    name, password, _ = user(ready["first"], "admin")
    with TestClient(app) as officer:
        login(officer, name, password)
        endpoint_id, headers, view = watching(officer, client)
        recording = officer.post(f"/api/v1/control/views/{view}/recording").json()["recording_id"]
        assert send(client, headers, image=jpeg()).json()["recording"] is True
        plain_endpoint, plain_headers, _ = watching(officer, client)
        _, their_headers, theirs = watching(other, client)
        assert officer.post("/api/v1/auth/logout").status_code == 200
    item = recording_of(other, endpoint_id, recording)
    assert item["recording"] is True and item["frames"] == 1, item
    assert audited("live.view_ended", endpoint_id) == 0
    assert audited("live.view_ended", plain_endpoint) == 1
    assert send(client, plain_headers, image=jpeg()).json()["watching"] is False
    assert send(client, headers, image=jpeg()).json()["recording"] is True
    with TestClient(app) as officer:
        login(officer, name, password)
        listed = officer.get("/api/v1/control").json()["recording_views"]
        assert any(item["view_id"] == view and item["recording"]["id"] == recording for item in listed), listed
        assert officer.post(f"/api/v1/control/views/{view}/end").status_code == 200
    item = recording_of(other, endpoint_id, recording)
    assert item["recording"] is False and item["ended_how"] == "stopped" and item["frames"] == 2, item
    send(client, their_headers, image=jpeg())
    assert other.get(f"/api/v1/control/views/{theirs}/frame?after=0").status_code == 200
    assert other.post(f"/api/v1/control/views/{theirs}/end").status_code == 200


@pytest.mark.parametrize("how", ["disabled", "unregistered", "viewer_access_revoked"])
def test_detached_recording_ends_when_its_authorization_is_withdrawn(client, ready, how):
    """Authorization changes close the recording even if the browser never returns."""
    name, password, user_id = user(client, "admin")
    with TestClient(app) as officer:
        login(officer, name, password)
        endpoint_id, headers, view = watching(officer, client)
        recording = officer.post(f"/api/v1/control/views/{view}/recording").json()["recording_id"]
        assert send(client, headers, image=jpeg()).json()["recording"] is True
        assert officer.post(f"/api/v1/control/views/{view}/end?leave=1").json()["ended"] is False
    if how == "disabled":
        assert client.patch(f"/api/v1/endpoints/{endpoint_id}", json={"enabled": False}).status_code == 200
    elif how == "unregistered":
        assert client.post(f"/api/v1/endpoints/{endpoint_id}/unregister", json={"reason": "Компьютер списан"}).status_code == 200
    else:
        assert client.patch(f"/api/v1/users/{user_id}", json={"enabled": False}).status_code == 200
    assert hook("live-sweep", {"after_seconds": 0})["ended"] >= 1
    item = recording_of(ready["second"], endpoint_id, recording)
    assert item["recording"] is False and item["ended_how"] == how and item["frames"] == 1, item
    assert audited("live.recording_stopped", endpoint_id) == 1


def test_recordings_are_kept_180_days(client, ready):
    """A recording is kept 180 days from its start, then deleted with its files; the deletion is audited."""
    officer = ready["first"]
    endpoint_id, headers, view = watching(officer, client)
    recording = officer.post(f"/api/v1/control/views/{view}/recording").json()["recording_id"]
    send(client, headers, image=jpeg())
    assert officer.post(f"/api/v1/control/views/{view}/end").status_code == 200
    assert recorded_files(recording)
    # An opening of the recording goes with it.
    assert officer.get(f"/api/v1/control/recordings/{recording}").status_code == 200
    hook("live-recordings-purge", {"days_ahead": 179})
    assert recording_of(officer, endpoint_id, recording) is not None
    assert hook("live-recordings-purge", {"days_ahead": 181})["deleted"] >= 1
    assert recording_of(officer, endpoint_id, recording) is None
    assert officer.get(f"/api/v1/control/recordings/{recording}").status_code == 404
    assert recorded_files(recording) == []
    assert audited("live.recording_deleted", endpoint_id) == 1
    with Session() as db:
        assert db.execute(text("SELECT count(*) FROM live_recording_access WHERE recording_id=:r"), {"r": recording}).scalar() == 0


def test_the_period_of_recordings_is_set_on_the_page_of_retention(client, ready):
    """«Хранение данных» shows the screen recordings of all three kinds with their periods. The period of the
    recordings of live control is changed there and applies to the recordings already kept; a recording still
    going is not deleted, it goes once it ends."""
    officer = ready["first"]
    endpoint_id, headers, view = watching(officer, client)
    recording = officer.post(f"/api/v1/control/views/{view}/recording").json()["recording_id"]
    picture = jpeg(7000)
    send(client, headers, image=picture)

    page = client.get("/api/v1/settings/retention").json()
    assert page["live_recordings_days"] == 180 and page["watch_recordings_days"] == 30
    kinds = {item["kind"]: item for item in page["recordings"]}
    assert list(kinds) == ["live", "watch", "sessions"], page["recordings"]
    live = kinds["live"]
    assert live["days"] == 180 and live["counted_from"] == "start" and live["setting"] == "live_recordings_days", live
    assert live["count"] >= 1 and live["going"] >= 1 and live["bytes"] >= len(picture) and live["next_due"], live
    assert kinds["watch"]["days"] == 30 and kinds["watch"]["counted_from"] == "end" and kinds["watch"]["setting"] == "watch_recordings_days"
    assert kinds["sessions"]["setting"] == "" and kinds["sessions"]["days"] >= 7

    # A client that sends only the old fields keeps the periods of recordings; a period is at least a day.
    old = {"events_days": 90, "evidence_days": 30, "notifications_days": 90}
    assert client.put("/api/v1/settings/retention", json=old).status_code == 200
    assert client.get("/api/v1/settings/retention").json()["live_recordings_days"] == 180
    assert client.put("/api/v1/settings/retention", json={"live_recordings_days": 0}).status_code == 422
    try:
        # One day: the recordings already kept follow at once.
        assert client.put("/api/v1/settings/retention", json={"live_recordings_days": 1}).status_code == 200
        item = recording_of(officer, endpoint_id, recording)
        shift = datetime.fromisoformat(item["expires_at"]) - datetime.fromisoformat(item["started_at"])
        assert abs(shift - timedelta(days=1)) < timedelta(seconds=1), item
        assert officer.get("/api/v1/control/recordings").json()["keep_days"] == 1
        assert audited("retention.updated", "") >= 1
        # The recording still goes: it is not deleted, though its day is over.
        hook("live-recordings-purge", {"days_ahead": 2})
        assert recording_of(officer, endpoint_id, recording) is not None
        assert officer.delete(f"/api/v1/control/views/{view}/recording").status_code == 200
        assert hook("live-recordings-purge", {"days_ahead": 2})["deleted"] >= 1
        assert recording_of(officer, endpoint_id, recording) is None and recorded_files(recording) == []
    finally:
        assert client.put("/api/v1/settings/retention", json={"live_recordings_days": 180}).status_code == 200
        officer.post(f"/api/v1/control/views/{view}/end")
