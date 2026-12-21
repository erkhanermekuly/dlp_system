"""A history links observations by a complete file digest, within the event reader's scope."""

from uuid import uuid4

from app.main import app
from harness import TestClient
from test_system import client, make_agent  # noqa: F401


PATH = "/api/v1/file-history"


def send(c, headers, *batch):
    response = c.post("/api/v1/agents/events:batch", headers=headers, json={"events": list(batch)})
    assert response.status_code == 200, response.text


def observation(event_type, digest, minute, user, **fields):
    return {"event_id": str(uuid4()), "event_type": event_type, "username": user,
            "occurred_at": f"2026-11-11T10:{minute:02}:00+05:00",
            "details": {"sha256": digest, "text": "never stored", **fields}}


def test_history_matches_the_file_not_a_name_or_a_message_and_obeys_restrictions(client):
    first, first_headers, _ = make_agent(client, department="History A " + uuid4().hex[:6])
    second, second_headers, _ = make_agent(client, department="History B " + uuid4().hex[:6])
    digest = uuid4().hex + uuid4().hex
    user = "hist-" + uuid4().hex[:8]
    # Escaped NUL in unrelated metadata is valid JSON, including in a pre-upgrade PostgreSQL event.
    start = observation("file.inspected", digest.upper(), 1, "LAB\\" + user, path="C:\\Заявки.xlsx", model="A\x00B")
    copied = observation("usb.file_written", digest, 2, user, path="E:\\Список.xlsx", serial="TEST-009")
    opened = observation("app.file_transfer", digest, 3, "tester", basis="opened", program="telegram.exe", path="D:\\Итоги.xlsx")
    tried = observation("web.upload", digest, 4, "tester", filename="Итоги.xlsx", domain="outside.example")
    # A later upload was reported before the earlier observations, including an earlier offline computer.
    send(client, second_headers, tried, opened,
         observation("file.inspected", "c" * 64, 1, "tester", path="C:\\Заявки.xlsx", other=digest),
         observation("web.message", digest, 3, "tester", subject="Text approval"),
         observation("web.approval_requested", digest, 1, "tester", kind="text"))
    send(client, first_headers, copied, start)

    def history(**query):
        result = client.get(PATH, params={"hash": digest.upper(), **query})
        assert result.status_code == 200, result.text
        assert "never stored" not in result.text
        return result.json()

    data = history()
    assert data["sha256"] == digest
    assert (data["total"], data["devices"], data["accounts"]) == (4, 2, 2)
    assert [item["id"] for item in data["items"]] == [event["event_id"] for event in (start, copied, opened, tried)]
    assert data["items"][0]["endpoint_id"] == first["endpoint_id"]
    assert data["items"][0]["details"]["model"] == "A\x00B"
    assert data["items"][3]["endpoint_id"] == second["endpoint_id"]
    assert data["items"][3]["details"]["domain"] == "outside.example"
    assert history(offset=1, limit=2)["items"] == data["items"][1:3]
    assert history(username=user.upper())["items"] == data["items"][:2]
    assert history(endpoint_id=second["endpoint_id"])["items"] == data["items"][2:]
    assert history(hash="a" * 64)["total"] == 0
    restriction = client.post("/api/v1/processing-restrictions", json={"account": user, "basis": "Заявление сотрудника № 17"})
    assert restriction.status_code == 201, restriction.text
    try:
        visible = history()
        assert (visible["total"], visible["devices"], visible["accounts"]) == (2, 1, 1)
        assert visible["items"] == data["items"][2:]
        assert history(endpoint_id=first["endpoint_id"])["total"] == 0
    finally:
        assert client.post("/api/v1/processing-restrictions/" + restriction.json()["id"] + "/lift",
                           json={"reason": "Сотрудник отозвал заявление"}).status_code == 200


def test_history_requires_access_and_a_complete_digest(client):
    with TestClient(app) as anonymous:
        assert anonymous.get(PATH, params={"hash": "a" * 64}).status_code == 401
    for invalid in ("", "ab" * 8, "f" * 65, "z" * 64):
        assert client.get(PATH, params={"hash": invalid}).status_code == 422
