"""0.7.0: special control (specification 7.18, acceptance test 21).

An order is placed by hand with a reason and a term, comes into force only after another officer approves
it, makes the agent record the screen, is replayed only with a stated reason, ends by itself at its term,
and its recordings are deleted when their retention is over."""

import os
from datetime import datetime, timezone, timedelta
from uuid import uuid4

import pytest
from sqlalchemy import text

import harness
from harness import TestClient, rate_windows
from test_system import app, client, make_agent, make_policy  # noqa: F401
from test_enterprise import user, login
from app.database import Session, now

SETTINGS = {"show_indicator": True, "interval_seconds": 15}
REASON = "Служебная проверка по обращению руководителя подразделения"


def jpeg(size=4000):
    return b"\xff\xd8\xff\xe0\x00\x10JFIF\x00" + os.urandom(size) + b"\xff\xd9"


def moment(**shift):
    return (datetime.now(timezone.utc) + timedelta(**shift)).isoformat()


@pytest.fixture(scope="module")
def staff():
    """Two information security officers and an auditor, each in a browser session of their own."""
    rate_windows.clear()
    people = {}
    with TestClient(app) as admin:
        login(admin, "admin", os.environ["DLP_ADMIN_PASSWORD"])
        for key, role in (("first", "admin"), ("second", "admin"), ("auditor", "admin")):
            name, password, _ = user(admin, role)
            session = TestClient(app)
            login(session, name, password)
            session.username = name
            people[key] = session
    yield people
    for session in people.values():
        session.close()


@pytest.fixture
def ready(staff):
    """The settings of special control are the defaults: the indicator is shown, a picture every 15 seconds."""
    r = staff["second"].put("/api/v1/watch/procedure", json=SETTINGS)
    assert r.status_code == 200, r.text
    return staff


def watched_agent(c, username, capabilities=("watch.screen", "usb.audit")):
    department = "Dept-" + uuid4().hex[:8]
    identity, headers, _ = make_agent(c, department)
    r = c.post("/api/v1/agents/heartbeat", headers=headers, json={"username": username, "capabilities": list(capabilities)})
    assert r.status_code == 200, r.text
    return identity | {"department": department}, headers


def place(officer, **fields):
    body = {"basis": "internal_review", "reason": REASON, "days": 5} | fields
    return officer.post("/api/v1/watch/orders", json=body)


def approve(officer, order_id, yes=True):
    return officer.post("/api/v1/watch/orders/" + order_id + "/decision", json={"approve": yes, "comment": "Основание проверено"})


def in_force(staff, **fields):
    """One administrator places the order and it is in force at once: duties are not separated."""
    r = place(staff["first"], **fields)
    assert r.status_code == 201, r.text
    assert r.json()["status"] == "active", r.json()
    return r.json()


def upload(c, headers, order_id, username, image=None, **fields):
    data = {
        "order_id": order_id,
        "frame_id": str(uuid4()),
        "captured_at": now(),
        "trigger": "interval",
        "monitor": "0",
        "monitors": "1",
        "username": username,
        "process": "winword.exe",
        "window_title": "Отчёт.docx — Word",
        "width": "1920",
        "height": "1080",
    } | fields
    r = c.post("/api/v1/agents/recordings", headers=headers, data=data, files={"frame": ("frame.jpg", image or jpeg(), "image/jpeg")})
    return data["frame_id"], r


def open_recordings(officer, order_id, reason="Проверка обстоятельств инцидента по поручению руководителя"):
    r = officer.post("/api/v1/watch/orders/" + order_id + "/access", json={"reason": reason})
    assert r.status_code == 200, r.text
    return r.json()["access_id"]


def audited(action, target):
    with Session() as db:
        return db.execute(text("SELECT count(*) FROM audit_log WHERE action=:a AND target=:t"), {"a": action, "t": target}).scalar()


def stored_file(order_id, frame_id):
    with Session() as db:
        key = db.execute(text("SELECT storage_key FROM recording_frames WHERE id=:i"), {"i": frame_id}).scalar()
    return harness.WORK / "data" / "recordings" / key if key else None


# ---------- the precondition and the two-person rule ----------


def test_orders_need_no_document(client, staff):
    """Decision of the project owner (16 Nov 2026): no approved procedure has to be entered before an order."""
    with Session() as db:
        db.execute(text("DELETE FROM settings WHERE \"key\"='watch_procedure'"))
        db.commit()
    rules = staff["first"].get("/api/v1/watch/procedure").json()
    assert rules["show_indicator"] is True and rules["interval_seconds"] == 15
    # "ready" stays true for consoles built before the change; no document is asked for.
    assert rules["ready"] is True and "document" not in rules
    r = place(staff["first"], username="ivanov-" + uuid4().hex[:6])
    assert r.status_code == 201 and r.json()["status"] == "active", r.text
    assert staff["first"].put("/api/v1/watch/procedure", json=SETTINGS | {"interval_seconds": 2}).status_code == 422
    r = staff["first"].put(
        "/api/v1/watch/procedure",
        # A document sent by an older console is accepted and ignored.
        json=SETTINGS | {"document": "Приказ № 1", "exclusions": {"processes": ["KeePass.exe", " keepass.exe "], "titles": ["Интернет-банк"]}},
    )
    assert r.status_code == 200, r.text
    saved = r.json()
    assert saved["recorded_by"] == staff["first"].username and "document" not in saved
    assert saved["exclusions"] == {"processes": ["keepass.exe"], "titles": ["интернет-банк"], "sites": []}
    assert audited("watch.procedure_updated", "") >= 1


def test_sites_excluded_from_recording_reach_the_agent(client, ready):
    """WT-06: sites (domains with their subdomains) the recording pauses on, along with programs and titles."""
    officer = ready["first"]
    for wrong in (["category:cloud"], ["не домен"]):
        assert officer.put("/api/v1/watch/procedure", json=SETTINGS | {"exclusions": {"sites": wrong}}).status_code == 422, wrong
    r = officer.put("/api/v1/watch/procedure", json=SETTINGS | {"exclusions": {"processes": [], "titles": [],
                                                                                 "sites": ["https://Online.Homebank.kz/login", "homebank.kz", "homebank.kz"]}})
    assert r.status_code == 200, r.text
    assert r.json()["exclusions"]["sites"] == ["online.homebank.kz", "homebank.kz"]
    name = "ivanov-" + uuid4().hex[:6]
    _, headers = watched_agent(client, "KAZUTB\\" + name)
    in_force(ready, username=name)
    watch = client.get("/api/v1/agents/policy", headers=headers).json()["watch"]
    assert watch[0]["exclusions"]["sites"] == ["online.homebank.kz", "homebank.kz"]
    assert officer.put("/api/v1/watch/procedure", json=SETTINGS).status_code == 200


def test_order_needs_reason_and_term_and_takes_effect_at_once(client, ready):
    first, second = ready["first"], ready["second"]
    name = "petrov-" + uuid4().hex[:6]
    identity, headers = watched_agent(client, "KAZUTB\\" + name)
    assert place(first, username=name, reason="").status_code == 422
    assert place(first, username=name, reason="коротко").status_code == 422
    assert place(first, username=name, days=31).status_code == 422
    assert place(first, username=name, days=0).status_code == 422
    assert place(first, username=name, basis="curiosity").status_code == 422
    assert place(first, reason=REASON).status_code == 422  # neither a user nor a computer
    assert place(first, username=name, basis="open_incident").status_code == 422  # no incident named

    # One role, duties not separated: the administrator who places the order puts it into effect.
    r = place(first, username=name)
    assert r.status_code == 201, r.text
    active = r.json()
    order = active
    assert active["status"] == "active" and active["requested_by"] == first.username and active["approver"] == first.username
    assert active["number"].startswith("OK-")
    started, expires = datetime.fromisoformat(active["starts_at"]), datetime.fromisoformat(active["expires_at"])
    assert expires - started == timedelta(days=5)
    assert [x["action"] for x in active["history"]] == ["requested", "approved"]
    assert place(first, username=name.upper()).status_code == 409  # one order per person at a time
    assert approve(second, order["id"]).status_code == 409  # nothing is left to decide
    assert audited("watch.requested", order["id"]) == 1 and audited("watch.approved", order["id"]) == 1

    watch = client.get("/api/v1/agents/policy", headers=headers).json()["watch"]
    assert len(watch) == 1
    assert watch[0]["order_id"] == order["id"] and watch[0]["username"] == name and watch[0]["interval_seconds"] == 15
    assert watch[0]["show_indicator"] is True and watch[0]["expires_at"] == active["expires_at"]
    # A computer where somebody else works, and an agent that cannot record, receive nothing.
    _, other = watched_agent(client, "KAZUTB\\somebody-else")
    assert client.get("/api/v1/agents/policy", headers=other).json()["watch"] == []
    _, old = watched_agent(client, "KAZUTB\\" + name, capabilities=("usb.audit",))
    assert client.get("/api/v1/agents/policy", headers=old).json()["watch"] == []
    # Every administrator, the bootstrap one included, sees the register and the audit records about it.
    listed = client.get("/api/v1/watch/orders", params={"q": name}).json()
    assert [x["id"] for x in listed] == [order["id"]]
    seen = client.get("/api/v1/audit-log", params={"q": "watch."}).json()
    assert any(x["action"] == "watch.approved" and x["target"] == order["id"] for x in seen)
    assert client.get("/api/v1/watch/attention").json()["pending_approval"] == 0


def test_early_end(client, ready):
    first = ready["first"]
    order = place(first, username="sidorov-" + uuid4().hex[:6]).json()
    assert first.post("/api/v1/watch/orders/" + order["id"] + "/end", json={"outcome": ""}).status_code == 422
    r = first.post("/api/v1/watch/orders/" + order["id"] + "/end", json={"outcome": "Проверка завершена досрочно"})
    assert r.status_code == 200 and r.json()["status"] == "ended", r.text
    assert first.post("/api/v1/watch/orders/" + order["id"] + "/end", json={"outcome": "Ещё раз"}).status_code == 409
    assert audited("watch.ended", order["id"]) == 1


# ---------- recording ----------


def test_recording_is_sealed_and_replayed_only_with_a_reason(client, ready):
    first, second, auditor = ready["first"], ready["second"], ready["auditor"]
    name = "akhmetov-" + uuid4().hex[:6]
    identity, headers = watched_agent(client, "KAZUTB\\" + name)
    order = in_force(ready, username=name, endpoint_id=identity["endpoint_id"])
    image = jpeg()
    frame, r = upload(client, headers, order["id"], "KAZUTB\\" + name, image)
    assert r.status_code == 200 and r.json() == {"stored": True}, r.text
    _, r = upload(client, headers, order["id"], "KAZUTB\\" + name, image, frame_id=frame)
    assert r.status_code == 200 and r.json() == {"duplicate": True}
    second_frame, r = upload(client, headers, order["id"], name, trigger="policy", monitor="1")
    assert r.status_code == 200, r.text
    # On disk the frame is sealed: the picture is not readable from the storage folder.
    path = stored_file(order["id"], frame)
    sealed = path.read_bytes()
    assert image not in sealed and image[:16] not in sealed and len(sealed) > len(image)

    activity = [
        {"id": str(uuid4()), "at": now(), "kind": "started", "process": "", "title": ""},
        {"id": str(uuid4()), "at": now(), "kind": "app", "process": "winword.exe", "title": "Отчёт.docx — Word"},
    ]
    r = client.post("/api/v1/agents/watch-activity", headers=headers, json={"order_id": order["id"], "items": activity})
    assert r.status_code == 200 and r.json() == {"accepted": 2}, r.text
    r = client.post("/api/v1/agents/watch-activity", headers=headers, json={"order_id": order["id"], "items": activity})
    assert r.json() == {"accepted": 0}
    bad = [{"id": str(uuid4()), "at": now(), "kind": "keystroke", "process": "", "title": ""}]
    assert client.post("/api/v1/agents/watch-activity", headers=headers, json={"order_id": order["id"], "items": bad}).status_code == 422

    timeline = "/api/v1/watch/orders/" + order["id"] + "/timeline"
    picture = "/api/v1/watch/frames/" + frame
    # Nothing opens without a stated reason.
    assert second.get(timeline).status_code == 403
    assert second.get(picture).status_code == 403
    assert second.post("/api/v1/watch/orders/" + order["id"] + "/access", json={"reason": "надо"}).status_code == 422
    access = open_recordings(second, order["id"])
    shown = second.get(timeline, params={"access": access})
    assert shown.status_code == 200, shown.text
    shown = shown.json()
    assert shown["total"] == 2 and [x["id"] for x in shown["frames"]] == [frame, second_frame]
    assert shown["frames"][0]["process"] == "winword.exe" and shown["frames"][1]["trigger"] == "policy"
    assert [x["kind"] for x in shown["activity"]] == ["started", "app"]
    r = second.get(picture, params={"access": access})
    assert r.status_code == 200 and r.headers["content-type"] == "image/jpeg" and r.content == image
    # The permission to view belongs to a person: another officer states a reason of their own.
    assert first.get(picture, params={"access": access}).status_code == 403
    # The log shows who looked and why; another administrator's access does not open the pictures for anyone else.
    log = auditor.get("/api/v1/watch/orders/" + order["id"] + "/access-log")
    assert log.status_code == 200, log.text
    assert [(x["viewer"], x["frames_viewed"]) for x in log.json()] == [(second.username, 1)]
    assert auditor.get(picture, params={"access": access}).status_code == 403
    assert client.get(picture, params={"access": access}).status_code == 403
    assert audited("watch.recordings_opened", order["id"]) == 1
    # A viewing does not last: half an hour later the reason is asked again.
    with Session() as db:
        db.execute(text("UPDATE recording_access_log SET opened_at=:t WHERE id=:i"), {"t": moment(minutes=-31), "i": access})
        db.commit()
    assert second.get(picture, params={"access": access}).status_code == 403


def test_requests_in_the_form_the_windows_agent_sends(client, ready):
    """The body is written out byte for byte the way agent-windows/WatchUploader.cs builds it: its own boundary,
    quoted names, no content type on text fields, the round-trip time format of .NET with seven fraction digits,
    and all monitors of one moment under the same time."""
    name = "dotnet-" + uuid4().hex[:6]
    identity, headers = watched_agent(client, "KAZUTB\\" + name)
    order = in_force(ready, username=name, endpoint_id=identity["endpoint_id"])
    taken = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f") + "7+00:00"
    image = jpeg()

    def body(monitor):
        boundary = "dlp-frame-" + uuid4().hex
        fields = {
            "order_id": order["id"],
            "frame_id": str(uuid4()),
            "captured_at": taken,
            "trigger": "window",
            "monitor": str(monitor),
            "monitors": "2",
            "username": name,
            "process": "msedge.exe",
            "window_title": "Почта — Microsoft Edge",
            "width": "1920",
            "height": "1080",
        }
        parts = b""
        for key, value in fields.items():
            parts += f'--{boundary}\r\nContent-Disposition: form-data; name="{key}"\r\n\r\n'.encode() + value.encode() + b"\r\n"
        parts += f'--{boundary}\r\nContent-Disposition: form-data; name="frame"; filename="frame.jpg"\r\nContent-Type: image/jpeg\r\n\r\n'.encode()
        parts += image + f"\r\n--{boundary}--\r\n".encode()
        return fields["frame_id"], parts, {"Content-Type": "multipart/form-data; boundary=" + boundary}

    sent = []
    for monitor in (0, 1):
        frame_id, content, kind = body(monitor)
        r = client.post("/api/v1/agents/recordings", headers=headers | kind, content=content)
        assert r.status_code == 200 and r.json() == {"stored": True}, r.text
        sent.append(frame_id)
    journal = {
        "order_id": order["id"],
        "items": [
            {"id": str(uuid4()), "at": taken, "kind": "started", "process": "", "title": ""},
            {"id": str(uuid4()), "at": taken, "kind": "throttled", "process": "", "title": "interval 22 s, cpu 9.41%"},
        ],
    }
    r = client.post("/api/v1/agents/watch-activity", headers=headers | {"Content-Type": "application/json; charset=utf-8"}, json=journal)
    assert r.status_code == 200 and r.json() == {"accepted": 2}, r.text
    access = open_recordings(ready["second"], order["id"])
    shown = ready["second"].get("/api/v1/watch/orders/" + order["id"] + "/timeline", params={"access": access}).json()
    assert [x["id"] for x in shown["frames"]] == sent and [x["monitor"] for x in shown["frames"]] == [0, 1]
    # Both monitors carry one moment: the console shows them side by side.
    assert shown["frames"][0]["captured_at"] == shown["frames"][1]["captured_at"]
    assert shown["frames"][0]["window_title"] == "Почта — Microsoft Edge"
    assert ready["second"].get("/api/v1/watch/frames/" + sent[1], params={"access": access}).content == image


def test_frames_outside_the_order_are_refused(client, ready):
    name = "omarov-" + uuid4().hex[:6]
    identity, headers = watched_agent(client, name)
    _, stranger = watched_agent(client, name)
    order = in_force(ready, username=name, endpoint_id=identity["endpoint_id"])
    _, r = upload(client, headers, order["id"], "somebody-else")
    assert r.status_code == 409
    _, r = upload(client, stranger, order["id"], name)  # the order names another computer
    assert r.status_code == 409
    _, r = upload(client, headers, order["id"], name, captured_at=moment(hours=-1))  # before the order began
    assert r.status_code == 409
    _, r = upload(client, headers, str(uuid4()), name)
    assert r.status_code == 409
    _, r = upload(client, headers, order["id"], name, image=b"MZ" + os.urandom(500))
    assert r.status_code == 422
    _, r = upload(client, headers, order["id"], name, trigger="keyboard")
    assert r.status_code == 422
    _, r = upload(client, headers, order["id"], name, image=jpeg(1600 * 1024))
    assert r.status_code == 413
    assert client.post("/api/v1/agents/recordings", data={"order_id": order["id"]}).status_code == 401

    # A second back: the server's clock on Windows moves in timer ticks and may stamp the end a few ms "earlier".
    during = moment(seconds=-1)
    r = ready["first"].post("/api/v1/watch/orders/" + order["id"] + "/end", json={"outcome": "Проверка завершена, нарушений нет"})
    assert r.status_code == 200 and r.json()["status"] == "ended" and r.json()["ended_by"] == ready["first"].username
    assert client.get("/api/v1/agents/policy", headers=headers).json()["watch"] == []
    # What the agent recorded while the order was in force is still accepted; anything later is not.
    _, r = upload(client, headers, order["id"], name, captured_at=during)
    assert r.status_code == 200 and r.json() == {"stored": True}, r.text
    _, r = upload(client, headers, order["id"], name)
    assert r.status_code == 409


def test_any_match_of_a_watched_user_is_a_high_incident(client, ready):
    name = "zhakupov-" + uuid4().hex[:6]
    identity, headers = watched_agent(client, "KAZUTB\\" + name)
    policy = make_policy(
        client, channel="usb", condition="any", mode="audit", severity="low", create_incident=False, department=identity["department"]
    )
    assert client.post("/api/v1/policies/" + policy["id"] + "/status", json={"status": "active"}).status_code == 200

    def send(username):
        event = {"event_id": str(uuid4()), "event_type": "usb.volume_connected", "occurred_at": now(), "username": username,
                 "details": {"serial": "W-" + uuid4().hex}}
        r = client.post("/api/v1/agents/events:batch", headers=headers, json={"events": [event]})
        assert r.status_code == 200, r.text
        rows = client.get("/api/v1/events", params={"endpoint_id": identity["endpoint_id"], "limit": 500}).json()["items"]
        return next(x for x in rows if x["id"] == event["event_id"])

    def incidents():
        return [x for x in client.get("/api/v1/incidents").json() if x["policy_id"] == policy["id"]]

    before = send("KAZUTB\\" + name)
    assert before["severity"] == "low" and "special_control" not in before["details"] and incidents() == []
    order = in_force(ready, username=name)
    quiet = send("KAZUTB\\colleague")
    assert quiet["severity"] == "low" and incidents() == []
    loud = send("KAZUTB\\" + name)
    assert loud["severity"] == "high" and loud["details"]["special_control"] == order["number"]
    found = incidents()
    assert len(found) == 1 and found[0]["severity"] == "high"
    assert order["number"] in found[0]["history"][0]["comment"]


# ---------- the term and the retention ----------


def test_order_ends_at_its_term_and_recordings_are_deleted(client, ready):
    first = ready["first"]
    name = "nurlanov-" + uuid4().hex[:6]
    identity, headers = watched_agent(client, name)
    order = in_force(ready, username=name, days=2)
    kept_name = "kept-" + uuid4().hex[:6]
    kept_identity, kept_headers = watched_agent(client, kept_name)
    kept = in_force(ready, username=kept_name, days=2)
    frame, r = upload(client, headers, order["id"], name)
    assert r.status_code == 200, r.text
    kept_frame, r = upload(client, kept_headers, kept["id"], kept_name)
    assert r.status_code == 200, r.text
    path, kept_path = stored_file(order["id"], frame), stored_file(kept["id"], kept_frame)
    assert path.exists() and kept_path.exists()

    # Three days or less are left: the initiator is reminded once.
    assert first.get("/api/v1/watch/attention").json()["expiring"] >= 2
    assert harness.hook("watch-run")["reminded"] >= 2
    assert harness.hook("watch-run")["reminded"] == 0
    assert audited("watch.expiry_reminder", order["id"]) == 1
    still = next(x for x in first.get("/api/v1/watch/orders", params={"q": name}).json() if x["id"] == order["id"])
    assert still["status"] == "active" and still["expiring"] is True

    # The term is over: the order ends by itself and the agent stops recording.
    assert harness.hook("watch-run", {"clock": moment(days=2, minutes=1)})["expired"] >= 2
    ended = next(x for x in first.get("/api/v1/watch/orders", params={"q": name}).json() if x["id"] == order["id"])
    assert ended["status"] == "expired" and ended["ended_by"] == "system" and ended["ended_at"] == ended["expires_at"]
    assert audited("watch.expired", order["id"]) == 1
    assert approve(ready["second"], order["id"]).status_code == 409

    # The second order is tied to a confirmed incident: its recordings are kept with the incident.
    policy = make_policy(client, channel="usb", condition="any", department=kept_identity["department"])
    assert client.post("/api/v1/policies/" + policy["id"] + "/status", json={"status": "active"}).status_code == 200
    event = {"event_id": str(uuid4()), "event_type": "usb.volume_connected", "occurred_at": now(), "details": {"serial": "K-" + uuid4().hex}}
    assert client.post("/api/v1/agents/events:batch", headers=kept_headers, json={"events": [event]}).status_code == 200
    incident = next(x for x in client.get("/api/v1/incidents").json() if x["policy_id"] == policy["id"])
    actions = "/api/v1/incidents/" + incident["id"] + "/actions"
    assert client.post(actions, json={"status": "assigned", "comment": "assign", "assignee": "Иванов"}).status_code == 200
    assert client.post(actions, json={"status": "confirmed", "comment": "confirmed", "resolution": "Подтверждено"}).status_code == 200
    r = first.post("/api/v1/watch/orders/" + kept["id"] + "/incident", json={"incident_id": incident["id"]})
    assert r.status_code == 200 and r.json()["incident_number"] == incident["number"], r.text

    # The period is set on the page «Хранение данных»: with 40 days the recordings are still there 31 days after the end.
    assert client.put("/api/v1/settings/retention", json={"watch_recordings_days": 40}).status_code == 200
    try:
        harness.hook("watch-run", {"clock": moment(days=33)})
        assert path.exists() and audited("watch.recordings_purged", order["id"]) == 0
    finally:
        assert client.put("/api/v1/settings/retention", json={"watch_recordings_days": 30}).status_code == 200

    # 29 days after the end nothing is deleted yet; after 30 days the recordings go, the register entry stays.
    harness.hook("watch-run", {"clock": moment(days=31)})
    assert path.exists() and audited("watch.recordings_purged", order["id"]) == 0
    result = harness.hook("watch-run", {"clock": moment(days=33)})
    assert result["purged"] >= 1
    assert not path.exists() and not path.parent.parent.exists()
    assert kept_path.exists()
    with Session() as db:
        count = lambda table, order_id: db.execute(text(f"SELECT count(*) FROM {table} WHERE order_id=:o"), {"o": order_id}).scalar()  # noqa: E731
        assert count("recording_frames", order["id"]) == 0 and count("session_recordings", order["id"]) == 0
        assert count("recording_frames", kept["id"]) == 1
    purged = next(x for x in first.get("/api/v1/watch/orders", params={"q": name}).json() if x["id"] == order["id"])
    assert purged["purged_at"] and purged["frames"] == 0 and purged["history"][-1]["action"] == "recordings_purged"
    assert audited("watch.recordings_purged", order["id"]) == 1 and audited("watch.recordings_purged", kept["id"]) == 0
    # A late frame of a purged order is not taken back.
    _, r = upload(client, headers, order["id"], name, captured_at=moment(minutes=-1))
    assert r.status_code == 409
    access = open_recordings(ready["second"], order["id"])
    assert ready["second"].get("/api/v1/watch/frames/" + frame, params={"access": access}).status_code == 404


def test_recording_that_does_not_run_is_an_operational_alert(client):
    """The agent reports when recording is ordered but its capture helper is not running; the officer on duty
    must see that, while a capability report about another channel stays a plain event."""
    identity, headers = watched_agent(client, "worker-" + uuid4().hex[:6])
    other, quiet = watched_agent(client, "worker-" + uuid4().hex[:6])

    def report(to, details):
        event = {"event_id": str(uuid4()), "event_type": "agent.capability_error", "occurred_at": now(), "details": details}
        assert client.post("/api/v1/agents/events:batch", headers=to, json={"events": [event]}).status_code == 200

    report(headers, {"channel": "watch", "reason": "capture_helper_start", "code": 5})
    report(quiet, {"channel": "usb"})
    harness.hook("monitor-evaluate", {"clock": None})
    with Session() as db:
        rows = db.execute(text('SELECT "key", kind, severity, title, details FROM operational_alerts WHERE "key" LIKE :suffix'), {"suffix": "%:watch"}).all()
    mine = [row for row in rows if identity["endpoint_id"] in row.key]
    assert len(mine) == 1 and mine[0].kind == "agent_error" and mine[0].severity == "high"
    assert mine[0].title.startswith("Запись экрана не ведётся")
    assert "capture_helper_start" in str(mine[0].details)
    assert not [row for row in rows if other["endpoint_id"] in row.key]
    listed = client.get("/api/v1/operations/alerts", params={"kind": "agent_error", "limit": 500}).json()["items"]
    assert any(alert["title"].startswith("Запись экрана не ведётся") and alert["endpoint_id"] == identity["endpoint_id"] for alert in listed)


def test_extension_is_a_new_decision(client, ready):
    first, second = ready["first"], ready["second"]
    name = "bekov-" + uuid4().hex[:6]
    order = in_force(ready, username=name, days=30)
    r = place(second, extends_id=order["id"], reason="Проверка не завершена: ждём ответа от подразделения", days=30)
    assert r.status_code == 201, r.text
    extension = r.json()
    # The extension is a new order in force at once; the one it prolongs ends here.
    assert extension["username"] == name and extension["extends_id"] == order["id"] and extension["status"] == "active"
    assert place(second, extends_id=order["id"], reason=REASON, days=10).status_code == 409  # the extension is in force
    previous = next(x for x in first.get("/api/v1/watch/orders", params={"q": name}).json() if x["id"] == order["id"])
    assert previous["status"] == "ended" and extension["number"] in previous["outcome"]
