"""Special control, second stage (ТЗ 2.1, WT-04 and WT-14).

WT-04: a copy of every file that leaves by a controlled channel (a removable medium, a site) and the addresses of the
pages opened, while the person is under special control. WT-14: continuous recording — a picture a second. The
agent side (copying, the browser extension, skipping unchanged pictures) is checked by its self-test and the
end-to-end run; here the server: what it takes, from whom, how it is opened and when it goes.
"""

import os
from datetime import datetime, timedelta, timezone
from uuid import uuid4

from sqlalchemy import text

import harness
from app.database import Session, now
from test_system import client  # noqa: F401
from test_watch import audited, in_force, moment, open_recordings, ready, staff, upload, watched_agent  # noqa: F401


def send_copy(c, headers, order_id, username, content, **fields):
    data = {"order_id": order_id, "id": str(uuid4()), "at": now(), "channel": "usb", "filename": "ведомость.xlsx", "destination": "4C530001 SanDisk",
            "username": username, "sha256": "", "size": str(len(content)), "truncated": "0"} | fields
    r = c.post("/api/v1/agents/shadow-copies", headers=headers, data=data, files={"file": ("copy.bin", content, "application/octet-stream")})
    return data["id"], r


def test_copies_of_files_that_left_and_pages_opened(client, ready):
    first, second = ready["first"], ready["second"]
    name = "serikbayev-" + uuid4().hex[:6]
    identity, headers = watched_agent(client, "KAZUTB\\" + name)
    order = in_force(ready, username=name, endpoint_id=identity["endpoint_id"])

    content = os.urandom(3000) + "Ведомость, ИИН 900515300018".encode()
    copy, r = send_copy(client, headers, order["id"], "KAZUTB\\" + name, content)
    assert r.status_code == 200 and r.json() == {"stored": True}, r.text
    assert send_copy(client, headers, order["id"], "KAZUTB\\" + name, content, id=copy)[1].json() == {"duplicate": True}
    web, r = send_copy(client, headers, order["id"], name, b"PK\x03\x04archive", channel="web", filename="C:\\Temp\\архив.zip", destination="web.telegram.org", size="90000000", truncated="1")
    assert r.status_code == 200, r.text
    # Somebody else's files, another channel, a closed order: refused.
    assert send_copy(client, headers, order["id"], "KAZUTB\\other", content)[1].status_code == 409
    assert send_copy(client, headers, order["id"], name, content, channel="print")[1].status_code == 422
    # The copy is sealed in the storage, never in clear.
    with Session() as db:
        key = db.execute(text("SELECT storage_key FROM watch_shadow_copies WHERE id=:i"), {"i": copy}).scalar()
    sealed = (harness.WORK / "data" / "recordings" / key).read_bytes()
    assert content not in sealed and content[:32] not in sealed

    # Pages opened: an entry «url» of the journal, address without the query.
    visits = [{"id": str(uuid4()), "at": now(), "kind": "url", "process": "web.telegram.org", "title": "https://web.telegram.org/k/ — Telegram Web"}]
    r = client.post("/api/v1/agents/watch-activity", headers=headers, json={"order_id": order["id"], "items": visits})
    assert r.status_code == 200 and r.json() == {"accepted": 1}, r.text

    copies = f"/api/v1/watch/orders/{order['id']}/shadow-copies"
    download = f"/api/v1/watch/shadow-copies/{copy}"
    assert second.get(copies).status_code == 403 and second.get(download).status_code == 403
    access = open_recordings(second, order["id"])
    listed = second.get(copies, params={"access": access})
    assert listed.status_code == 200, listed.text
    by_id = {x["id"]: x for x in listed.json()}
    assert by_id[copy]["filename"] == "ведомость.xlsx" and by_id[copy]["channel"] == "usb" and by_id[copy]["truncated"] is False
    assert by_id[web]["filename"] == "архив.zip" and by_id[web]["destination"] == "web.telegram.org" and by_id[web]["truncated"] is True
    got = second.get(download, params={"access": access})
    assert got.status_code == 200 and got.content == content and "attachment" in got.headers["content-disposition"]
    assert audited("watch.shadow_copy_downloaded", order["id"]) == 1
    assert first.get(download, params={"access": access}).status_code == 403
    timeline = second.get(f"/api/v1/watch/orders/{order['id']}/timeline", params={"access": access}).json()
    assert [a["process"] for a in timeline["activity"] if a["kind"] == "url"] == ["web.telegram.org"]

    # When the order ends, nothing more is taken.
    assert first.post(f"/api/v1/watch/orders/{order['id']}/end", json={"outcome": "no_violation", "comment": "Проверка завершена"}).status_code == 200
    assert send_copy(client, headers, order["id"], name, content)[1].status_code == 409


def test_continuous_recording_is_a_picture_a_second(client, ready):
    name = "video-" + uuid4().hex[:6]
    identity, headers = watched_agent(client, "KAZUTB\\" + name)
    order = in_force(ready, username=name, endpoint_id=identity["endpoint_id"], interval_seconds=1)
    assert order["interval_seconds"] == 1
    delivered = [o for o in client.get("/api/v1/agents/policy", headers=headers).json()["watch"] if o["order_id"] == order["id"]]
    assert delivered and delivered[0]["interval_seconds"] == 1
    assert upload(client, headers, order["id"], name)[1].status_code == 200
    assert ready["first"].post("/api/v1/watch/orders", json={"basis": "internal_review", "reason": "Проверка обстоятельств по служебной записке", "days": 5,
                                                             "username": name, "interval_seconds": 0}).status_code in (201, 422)


def test_day_recording_with_hourly_snapshots_and_device_status(client, ready):
    name = "day-" + uuid4().hex[:6]
    capabilities = ["watch.screen", "watch.hourly"]
    identity, headers = watched_agent(client, name, capabilities)
    other, other_headers = watched_agent(client, "other", capabilities)
    endpoint_id = identity["endpoint_id"]
    endpoint_path = f"/api/v1/endpoints/{endpoint_id}"
    order = in_force(ready, username=name, endpoint_id=endpoint_id, interval_seconds=1, days=1, hourly_snapshots=True)
    order_id = order["id"]
    started, expires = (datetime.fromisoformat(order[key]) for key in ("starts_at", "expires_at"))
    assert expires - started == timedelta(hours=24)
    policy = client.get("/api/v1/agents/policy", headers=headers).json()["watch"][0]
    assert policy["starts_at"] == order["starts_at"] and policy["hourly_snapshots"] is True
    assert client.get(endpoint_path).json()["screen_recording"]["status"] == "waiting"

    def heartbeat(entries, agent_headers=headers):
        response = client.post("/api/v1/agents/heartbeat", headers=agent_headers,
                               json={"username": name, "capabilities": capabilities, "watch_recordings": entries})
        assert response.status_code == 200, response.text

    report = {"order_id": order_id, "username": name, "status": "recording"}
    heartbeat([report], other_headers)
    assert client.get(f"/api/v1/endpoints/{other['endpoint_id']}").json()["screen_recording"] is None
    heartbeat([report | {"username": "other"}, report | {"status": "invalid"}, "invalid"])
    assert client.get(endpoint_path).json()["screen_recording"]["status"] == "waiting"

    ordinary, r = upload(client, headers, order_id, name)
    assert r.status_code == 200, r.text
    hourly, r = upload(client, headers, order_id, name, trigger="hourly")
    assert r.status_code == 200, r.text
    waiting = client.get(endpoint_path).json()["screen_recording"]
    assert waiting["status"] == "waiting" and waiting["last_frame_at"]
    heartbeat([report])
    recording = client.get(endpoint_path).json()["screen_recording"]
    assert recording["status"] == "recording" and recording["last_reported_at"]
    assert recording["hourly_snapshots"] is True and recording["order_id"] == order_id
    assert next(row for row in client.get("/api/v1/endpoints").json() if row["id"] == endpoint_id)["screen_recording"] == recording
    heartbeat([report | {"status": "locked"}])
    assert client.get(endpoint_path).json()["screen_recording"]["status"] == "locked"
    heartbeat([])
    assert client.get(endpoint_path).json()["screen_recording"]["status"] == "unconfirmed"

    officer = ready["second"]
    timeline = f"/api/v1/watch/orders/{order_id}/timeline"
    access = open_recordings(officer, order_id)
    assert {frame["id"] for frame in officer.get(timeline, params={"access": access}).json()["frames"]} == {ordinary, hourly}
    frames = officer.get(timeline, params={"access": access, "trigger": "hourly"}).json()["frames"]
    assert [(frame["id"], frame["trigger"]) for frame in frames] == [(hourly, "hourly")]

    # Simulate a loss of contact and the end of the 24-hour order before the last checkpoint arrives.
    with Session() as db:
        db.execute(text("UPDATE endpoints SET last_seen=:at WHERE id=:id"), {"at": moment(minutes=-3), "id": endpoint_id})
        db.commit()
    assert client.get(endpoint_path).json()["screen_recording"]["status"] == "offline"
    expiry = datetime.now(timezone.utc) - timedelta(seconds=1)
    with Session() as db:
        db.execute(text("UPDATE watch_orders SET starts_at=:start, expires_at=:end WHERE id=:id"),
                   {"start": (expiry - timedelta(hours=24)).isoformat(), "end": expiry.isoformat(), "id": order_id})
        db.commit()
    harness.hook("watch-run", {"clock": moment()})
    assert client.get(endpoint_path).json()["screen_recording"] is None
    late = upload(client, headers, order_id, name, trigger="hourly", captured_at=(expiry - timedelta(seconds=1)).isoformat())[1]
    assert late.status_code == 200 and late.json() == {"stored": True}, late.text
    rejected = upload(client, headers, order_id, name, trigger="hourly", captured_at=(expiry + timedelta(seconds=1)).isoformat())[1]
    assert rejected.status_code == 409, rejected.text

    disabled = in_force(ready, username=name, endpoint_id=endpoint_id, interval_seconds=1, days=1)
    assert disabled["hourly_snapshots"] is False
    assert upload(client, headers, disabled["id"], name, trigger="hourly")[1].status_code == 422


def test_recording_frame_cursor_keeps_tied_frames(client, ready):
    name = "pages-" + uuid4().hex[:6]
    identity, headers = watched_agent(client, name)
    officer = ready["first"]
    order_id = in_force(ready, username=name, endpoint_id=identity["endpoint_id"], days=1, interval_seconds=1)["id"]
    seed_id = "00000000-0000-4000-8000-000000000000"
    assert upload(client, headers, order_id, name, frame_id=seed_id)[1].status_code == 200
    # A burst of frames can share a timestamp and a monitor. Seed only the metadata to exercise the page boundary.
    with Session() as db:
        db.execute(text("""INSERT INTO recording_frames (id, recording_id, order_id, captured_at, trigger_kind, monitor, process, window_title, width, height, size, sha256, storage_key)
            SELECT :id, recording_id, order_id, captured_at, trigger_kind, monitor, process, window_title, width, height, size, sha256, storage_key
            FROM recording_frames WHERE id=:seed"""), [{"id": f"00000000-0000-4000-8000-{i:012d}", "seed": seed_id} for i in range(1, 6001)])
        db.commit()
    timeline = f"/api/v1/watch/orders/{order_id}/timeline"
    access = open_recordings(officer, order_id)
    first = officer.get(timeline, params={"access": access}).json()
    assert first["total"] == 6001 and len(first["frames"]) == 6000 and first["truncated"]
    params = {"access": access, "frame_cursor": first["next_frame_cursor"], "from": first["from"], "to": first["to"]}
    last = officer.get(timeline, params=params).json()
    assert not last["truncated"] and last["next_frame_cursor"] == ""
    assert [frame["id"] for frame in last["frames"]] == ["00000000-0000-4000-8000-000000006000"]
    assert officer.get(timeline, params=params | {"trigger": "hourly"}).status_code == 422

    # A realistic boundary containing two monitors stays on one page.
    monitors = ["00000000-0000-4000-8000-000000005999", "00000000-0000-4000-8000-000000006000"]
    later = datetime.fromisoformat(first["last"]) + timedelta(seconds=1)
    with Session() as db:
        db.execute(text("UPDATE recording_frames SET captured_at=:at, monitor=:monitor WHERE id=:id"),
                   [{"at": later.isoformat(timespec="microseconds"), "monitor": index, "id": frame_id} for index, frame_id in enumerate(monitors)])
        db.commit()
    first = officer.get(timeline, params={"access": access}).json()
    assert len(first["frames"]) == 5999 and first["truncated"]
    params = {"access": access, "frame_cursor": first["next_frame_cursor"], "from": first["from"], "to": first["to"]}
    last = officer.get(timeline, params=params).json()
    assert [frame["id"] for frame in last["frames"]] == monitors
