"""Special control, second stage (ТЗ 2.1, WT-04 and WT-14).

WT-04: a copy of every file that leaves by a controlled channel (a removable medium, a site) and the addresses of the
pages opened, while the person is under special control. WT-14: continuous recording — a picture a second. The
agent side (copying, the browser extension, skipping unchanged pictures) is checked by its self-test and the
end-to-end run; here the server: what it takes, from whom, how it is opened and when it goes.
"""

import os
from uuid import uuid4

from sqlalchemy import text

from app.database import Session, now
from test_system import client  # noqa: F401
from test_watch import audited, in_force, open_recordings, ready, staff, upload, watched_agent  # noqa: F401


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
    import harness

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
