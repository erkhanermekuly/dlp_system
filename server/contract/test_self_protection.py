import base64
import os
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from uuid import uuid4

import pytest
from sqlalchemy import select, text

from app.database import OperationalAlert, Session
from app.main import app, rate_windows
from harness import TestClient
from test_asvs import age_confirmation
from test_operations import run_monitor
from test_system import audited, make_agent


CAPABILITY = "selfprotect.console_uninstall"
OFFICERS_ENV = "DLP_AGENT_UNINSTALL_OFFICER_IDS"
CLAIM = "/api/v1/agents/uninstall/claim"
REASON = "Вывод рабочей станции из эксплуатации"


@pytest.fixture()
def client():
    rate_windows.clear()
    with TestClient(app) as c:
        assert (
            c.post("/api/v1/auth/login", json={"username": "admin", "password": os.environ["DLP_ADMIN_PASSWORD"]}).status_code
            == 200
        )
        yield c


def removal_path(endpoint):
    return f"/api/v1/endpoints/{endpoint}/allow-uninstall"


def protection_for(client, headers):
    response = client.get("/api/v1/agents/policy", headers=headers)
    assert response.status_code == 200, response.text
    protection = response.json()["protection"]
    assert protection["uninstall_allowed_until"] == ""
    legacy = protection["password"]
    assert legacy["iterations"] == 200000
    assert len(base64.b64decode(legacy["salt"], validate=True)) == 16
    assert len(base64.b64decode(legacy["hash"], validate=True)) == 32
    return protection


def released(client, headers, version="0.9.25", capabilities=(CAPABILITY,)):
    response = client.post("/api/v1/agents/heartbeat", headers=headers, json={"agent_version": version, "capabilities": list(capabilities)})
    assert response.status_code == 200, response.text


def test_whoever_manages_devices_orders_removal_unless_officers_are_listed(client, monkeypatch):
    """The administrator removes agents without any preparation of the server; an installation that lists its officers
    keeps the right to them. A token of an external system never has it."""
    monkeypatch.delenv(OFFICERS_ENV, raising=False)
    identity, headers, _ = make_agent(client)
    released(client, headers)
    path = removal_path(identity["endpoint_id"])
    assert "agent_uninstall" in client.get("/api/v1/auth/me").json()["permissions"]
    assert client.get("/api/v1/settings/agent-protection").status_code == 404
    assert client.put("/api/v1/settings/agent-protection", json={"password": "Former-Password-2026"}).status_code == 404

    monkeypatch.setenv(OFFICERS_ENV, str(uuid4()))
    assert "agent_uninstall" not in client.get("/api/v1/auth/me").json()["permissions"]
    assert client.post(path, json={}).status_code == 403
    monkeypatch.delenv(OFFICERS_ENV)

    issued = client.post("/api/v1/api-tokens", json={"name": "Self protection test", "permissions": ["devices"]})
    assert issued.status_code == 201, issued.text
    bearer = {"Authorization": "Bearer " + issued.json()["token"]}
    with TestClient(app) as without_cookie:
        assert without_cookie.post(path, headers=bearer, json={}).status_code == 401
        assert without_cookie.post(CLAIM, headers=bearer, json={}).status_code == 401
    assert client.post(CLAIM, json={}).status_code == 401

    age_confirmation(client)
    stale = client.post(path, json={})
    assert stale.status_code == 403 and stale.json()["reauth_required"] is True, stale.text
    confirmation = client.post("/api/v1/auth/confirm", json={"password": os.environ["DLP_ADMIN_PASSWORD"]})
    assert confirmation.status_code == 200, confirmation.text
    # One click: no term and no reason are asked for, and the order waits for a computer that is away.
    ordered = client.post(path, json={})
    assert ordered.status_code == 200 and ordered.json()["removal_state"] == "waiting", ordered.text
    waits = datetime.fromisoformat(ordered.json()["uninstall_allowed_until"]) - datetime.now(timezone.utc)
    assert 29 <= waits.days <= 30


def test_console_removal_is_claimed_once_by_the_target_device(client):
    identity, headers, _ = make_agent(client)
    _, other_headers, _ = make_agent(client)
    path = removal_path(identity["endpoint_id"])
    assert protection_for(client, headers)["remove_pending"] is False
    released(client, headers)
    released(client, other_headers)
    assert client.post(path, json={"minutes": 43201}).status_code == 422
    assert client.post(path, json={"reason": "x" * 501}).status_code == 422

    allowed = client.post(path, json={"minutes": 60, "reason": REASON})
    assert allowed.status_code == 200, allowed.text
    assert client.post(path, json={}).status_code == 409
    until = allowed.json()["uninstall_allowed_until"]
    assert until
    detail = f"/api/v1/endpoints/{identity['endpoint_id']}"
    assert client.get(detail).json()["uninstall_allowed_until"] == until
    assert protection_for(client, headers)["remove_pending"] is True
    assert protection_for(client, other_headers)["remove_pending"] is False
    assert client.post(CLAIM, headers=other_headers, json={}).status_code == 409
    assert client.post(CLAIM, headers=headers, json={"endpoint_id": identity["endpoint_id"]}).status_code == 422

    with ThreadPoolExecutor(2) as requests:
        attempts = [requests.submit(client.post, CLAIM, headers=headers, json={}) for _ in range(2)]
        claimed, refused = sorted((attempt.result() for attempt in attempts), key=lambda result: result.status_code)
    assert claimed.status_code == 200 and claimed.json()["authorized"] is True, claimed.text
    assert refused.status_code == 409, refused.text
    assert client.post(CLAIM, headers=headers, json={}).status_code == 409
    state = client.get(detail).json()
    assert state["uninstall_allowed_until"] == "" and state["uninstall_claimed_at"], state
    assert state["removal_state"] == "running", state
    assert protection_for(client, headers)["remove_pending"] is False
    assert client.post(path, json={"minutes": 0}).status_code == 409
    assert audited("agent.uninstall_allowed", identity["endpoint_id"]) == 1
    assert audited("agent.uninstall_claimed", identity["endpoint_id"]) == 1


def test_cancelled_and_expired_removal_commands_are_refused(client):
    identity, headers, _ = make_agent(client)
    released(client, headers)
    endpoint = identity["endpoint_id"]
    path = removal_path(endpoint)

    assert client.post(path, json={}).status_code == 200
    cancelled = client.post(path, json={"minutes": 0, "reason": "План вывода устройства изменился"})
    assert cancelled.status_code == 200 and cancelled.json()["uninstall_allowed_until"] == "", cancelled.text
    assert protection_for(client, headers)["remove_pending"] is False
    assert client.post(CLAIM, headers=headers, json={}).status_code == 409

    assert client.post(path, json={}).status_code == 200
    with Session() as db:
        db.execute(
            text("UPDATE endpoints SET uninstall_allowed_until=:past WHERE id=:id"),
            {"past": "2000-01-01T00:00:00Z", "id": endpoint},
        )
        db.commit()
    assert protection_for(client, headers)["remove_pending"] is False
    assert client.post(CLAIM, headers=headers, json={}).status_code == 409


@pytest.mark.parametrize("ordered_first", [True, False])
@pytest.mark.parametrize("way", ["disabled", "revoked"])
def test_an_agent_out_of_the_system_is_still_removed(client, way, ordered_first):
    """Revoking the registration or switching the device off does not stop the program on the computer: an order given
    before or after reaches it. Until then it applies no policy, and nothing but its removal is served to it."""
    identity, headers, _ = make_agent(client)
    _, stranger, _ = make_agent(client)
    released(client, headers)
    endpoint = f"/api/v1/endpoints/{identity['endpoint_id']}"
    path = endpoint + "/allow-uninstall"

    def leave():
        gone = (
            client.patch(endpoint, json={"enabled": False})
            if way == "disabled"
            else client.post(endpoint + "/unregister", json={"reason": REASON})
        )
        assert gone.status_code == 200, gone.text

    if ordered_first:
        assert client.post(path, json={}).status_code == 200
        leave()
    else:
        leave()
        assert client.get("/api/v1/agents/policy", headers=headers).status_code == 401
        assert client.post(CLAIM, headers=headers, json={}).status_code == 401
        assert client.post(path, json={}).status_code == 200
    assert client.get(endpoint).json()["removal_state"] == "waiting"

    answer = client.get("/api/v1/agents/policy", headers=headers)
    assert answer.status_code == 200, answer.text
    assert answer.json()["policies"] == [] and answer.json()["watch"] == [] and answer.json()["bulk_export"] == {"enabled": False}
    assert answer.json()["protection"]["remove_pending"] is True
    events = client.post(
        "/api/v1/agents/events:batch",
        headers=headers,
        json={"events": [{"event_id": str(uuid4()), "event_type": "usb.volume_connected", "occurred_at": datetime.now(timezone.utc).isoformat()}]},
    )
    # «disabled», not «unknown»: at «unknown» the agent registers anew where a token was left on the computer.
    assert events.status_code == 401 and events.json()["agent"] == "disabled", events.text
    assert client.get("/api/v1/agents/content-sets", headers=headers).status_code == 401
    before = client.get(endpoint).json()
    released(client, headers, "0.9.26")
    after = client.get(endpoint).json()
    assert after["agent_version"] == "0.9.26" and after["last_seen"] == before["last_seen"] and after["username"] == before["username"]

    assert client.post(CLAIM, headers=stranger, json={}).status_code == 409
    claimed = client.post(CLAIM, headers=headers, json={})
    assert claimed.status_code == 200 and claimed.json()["authorized"] is True, claimed.text
    # The order is spent: the agent is out of the system again.
    assert client.post(CLAIM, headers=headers, json={}).status_code == 401
    assert client.get("/api/v1/agents/policy", headers=headers).status_code == 401
    assert client.get(endpoint).json()["removal_state"] == "running"
    assert audited("agent.uninstall_claimed", identity["endpoint_id"]) == 1


def test_an_agent_too_old_to_remove_itself_is_not_told_to(client):
    """Agents 0.9.16–0.9.24 refuse their own removal and report it as tampering once a minute: they keep the order
    waiting and are updated first."""
    identity, headers, _ = make_agent(client)
    path = removal_path(identity["endpoint_id"])
    released(client, headers, "0.9.16")
    ordered = client.post(path, json={})
    assert ordered.status_code == 200 and ordered.json()["removal_state"] == "needs_update", ordered.text
    assert protection_for(client, headers)["remove_pending"] is False
    released(client, headers, "0.9.25")
    assert client.get(f"/api/v1/endpoints/{identity['endpoint_id']}").json()["removal_state"] == "waiting"
    assert protection_for(client, headers)["remove_pending"] is True
    released(client, headers, "0.9.25", ("usb.audit",))
    assert client.get(f"/api/v1/endpoints/{identity['endpoint_id']}").json()["removal_state"] == "unsupported"
    assert protection_for(client, headers)["remove_pending"] is False


def test_a_removed_agent_is_silent_without_an_alert(client):
    identity, headers, _ = make_agent(client)
    released(client, headers)
    endpoint = identity["endpoint_id"]
    assert client.post(removal_path(endpoint), json={}).status_code == 200
    assert client.post(CLAIM, headers=headers, json={}).status_code == 200

    def moments(seen, claimed):
        with Session() as db:
            db.execute(
                text("UPDATE endpoints SET last_seen=:seen, last_agent_contact_at=:seen, enrolled_at=:seen, uninstall_claimed_at=:claimed WHERE id=:id"),
                {"seen": seen, "claimed": claimed, "id": endpoint},
            )
            db.commit()

    def silent():
        run_monitor()
        with Session() as db:
            return db.scalar(select(OperationalAlert.status).where(OperationalAlert.key == "offline:" + endpoint))

    moments("2026-01-12T05:00:00.000000+00:00", "2026-01-12T05:01:00.000000+00:00")
    assert client.get(f"/api/v1/endpoints/{endpoint}").json()["removal_state"] == "removed"
    assert silent() is None
    moments("2026-01-12T07:00:00.000000+00:00", "2026-01-12T05:01:00.000000+00:00")
    assert client.get(f"/api/v1/endpoints/{endpoint}").json()["removal_state"] == "failed"
    assert silent() == "open"


def test_regular_admin_cannot_take_over_officer_account(client, monkeypatch):
    created = client.post(
        "/api/v1/users",
        json={
            "username": "officer-" + uuid4().hex[:8],
            "name": "Специалист ИБ",
            "role": "admin",
            "password": "Steppe-Wind-Over-Turkestan-7",
        },
    )
    assert created.status_code == 201, created.text
    officer = created.json()["id"]
    monkeypatch.setenv(OFFICERS_ENV, officer)
    path = f"/api/v1/users/{officer}"
    changed = client.patch(path, json={"enabled": False})
    assert changed.status_code == 403, changed.text
    reset = client.post(path + "/reset-password", json={"new_password": "Caspian-Shore-Morning-42"})
    assert reset.status_code == 403, reset.text
    assert next(user for user in client.get("/api/v1/users").json() if user["id"] == officer)["enabled"] is True


def test_tamper_event_is_high_severity_and_opens_an_incident(client):
    """SP-04: whatever the policies say, an attempt to stop, change or remove the agent is of high severity and opens
    a system incident for the officer; a second attempt of the same kind joins the open incident."""
    identity, headers, _ = make_agent(client)

    def tamper(event_type):
        event = {
            "event_id": str(uuid4()),
            "event_type": event_type,
            "occurred_at": datetime.now(timezone.utc).isoformat(),
            "details": {"reason": "wrong_password"},
        }
        response = client.post("/api/v1/agents/events:batch", headers=headers, json={"events": [event]})
        assert response.status_code == 200, response.text
        return event["event_id"]

    first = tamper("agent.tamper.stopped")
    events = client.get("/api/v1/events?endpoint_id=" + identity["endpoint_id"]).json()["items"]
    stored = next(e for e in events if e["id"] == first)
    assert stored["severity"] == "high"

    incidents = [i for i in client.get("/api/v1/incidents").json() if i["endpoint_id"] == identity["endpoint_id"]]
    opened = [i for i in incidents if i["title"] == "Самозащита агента: попытка остановить службу агента"]
    assert len(opened) == 1, [i["title"] for i in incidents]
    assert opened[0]["severity"] == "high"
    assert first in opened[0]["event_ids"]

    # A second stop joins the same incident rather than opening another.
    second = tamper("agent.tamper.stopped")
    again = [
        i
        for i in client.get("/api/v1/incidents").json()
        if i["endpoint_id"] == identity["endpoint_id"]
        and i["title"] == "Самозащита агента: попытка остановить службу агента"
    ]
    assert len(again) == 1
    assert second in again[0]["event_ids"]

    # A different kind of tamper opens its own incident with its own title.
    tamper("agent.tamper.firewall")
    firewall = [
        i
        for i in client.get("/api/v1/incidents").json()
        if i["endpoint_id"] == identity["endpoint_id"] and i["title"] == "Самозащита агента: брандмауэр блокирует связь агента"
    ]
    assert len(firewall) == 1
