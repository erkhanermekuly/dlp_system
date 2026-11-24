"""What the person at a computer sees: the window about a refusal and the watermark over the screen, set in the console
and delivered to the agents with the policies."""

from datetime import datetime, timezone
from uuid import uuid4

from test_system import audited, client, make_agent  # noqa: F401


def test_the_window_about_a_refusal_is_set_in_russian_and_kazakh_and_reaches_the_agents(client):
    defaults = client.get("/api/v1/settings/user-notice").json()
    assert defaults["title_ru"] == "Действие заблокировано" and defaults["title_kk"] == "Әрекет бұғатталды" and defaults["seconds"] == 15
    mine = defaults | {"title_ru": "Отправка запрещена", "warning_kk": "Оқиға тіркелді.", "seconds": 20}
    r = client.put("/api/v1/settings/user-notice", json=mine)
    assert r.status_code == 200 and r.json()["title_ru"] == "Отправка запрещена", r.text
    assert audited("settings.user_notice_changed", "") >= 1
    assert client.put("/api/v1/settings/user-notice", json=mine | {"seconds": 1}).status_code == 422
    assert client.put("/api/v1/settings/user-notice", json=mine | {"title_ru": "", "title_kk": ""}).status_code == 422
    _, headers, _ = make_agent(client)
    answer = client.get("/api/v1/agents/policy", headers=headers).json()
    assert answer["user_notice"]["title_ru"] == "Отправка запрещена" and answer["user_notice"]["warning_kk"] == "Оқиға тіркелді." and answer["user_notice"]["seconds"] == 20
    client.put("/api/v1/settings/user-notice", json=defaults)


def test_the_watermark_is_shown_on_the_computers_of_its_scope(client):
    department = "Водяной знак " + uuid4().hex[:6]
    _, inside, _ = make_agent(client, department=department)
    _, outside, _ = make_agent(client, department="Другое " + uuid4().hex[:6])
    off = client.get("/api/v1/agents/policy", headers=inside).json()["watermark"]
    assert off["enabled"] is False and "{user}" in off["text"]
    mark = client.get("/api/v1/settings/watermark").json() | {"enabled": True, "text": "{user} · {computer}\n{date} {time}", "opacity": 15, "angle": 45,
                                                               "color": "#3366CC", "departments": [department]}
    r = client.put("/api/v1/settings/watermark", json=mark)
    assert r.status_code == 200, r.text
    shown = client.get("/api/v1/agents/policy", headers=inside).json()["watermark"]
    assert shown["enabled"] is True and shown["opacity"] == 15 and shown["angle"] == 45 and shown["color"] == "#3366CC" and "departments" not in shown
    assert client.get("/api/v1/agents/policy", headers=outside).json()["watermark"]["enabled"] is False
    # Every computer when no scope is named.
    assert client.put("/api/v1/settings/watermark", json=mark | {"departments": []}).status_code == 200
    assert client.get("/api/v1/agents/policy", headers=outside).json()["watermark"]["enabled"] is True
    for wrong in ({"color": "blue"}, {"opacity": 95}, {"font_size": 2}, {"text": ""}, {"font": "Arial; DROP"}):
        assert client.put("/api/v1/settings/watermark", json=mark | wrong).status_code == 422, wrong
    assert audited("settings.watermark_changed", "") >= 2
    client.put("/api/v1/settings/watermark", json=mark | {"enabled": False, "departments": []})


def test_the_number_of_a_refusal_finds_its_event(client):
    """The window names the refusal «DLP-…»; the person tells it to the security officer, who finds the event by it."""
    i, h, _ = make_agent(client)
    number = "DLP-" + uuid4().hex[:8].upper()
    event = {"event_id": str(uuid4()), "event_type": "web.upload", "occurred_at": datetime.now(timezone.utc).isoformat(),
             "details": {"filename": "ведомость.xlsx", "domain": "chatgpt.com", "how": "drop", "reference": number,
                         "enforcement_status": "blocked", "enforcement_mechanism": "browser.extension"}}
    assert client.post("/api/v1/agents/events:batch", headers=h, json={"events": [event]}).json()["accepted"] == [event["event_id"]]
    for asked in (number, number.lower(), " " + number + " "):
        found = client.get("/api/v1/events", params={"q": asked}).json()["items"]
        assert [row["id"] for row in found] == [event["event_id"]], (asked, found)
        assert found[0]["details"]["reference"] == number
    assert client.get("/api/v1/events", params={"q": "DLP-00000000"}).json()["items"] == []
