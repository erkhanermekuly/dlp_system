"""OWASP ASVS level 2 (ТЗ 2.1, SC-05): common and guessable passwords are refused (2.1.7); the most sensitive actions
need the password entered within the last minutes (3.7.1), and wrong confirmations count as failed sign-ins; a session
ends after 30 minutes without the person (3.3.2), whatever the open console polls by itself."""

import os
import time
from hashlib import sha256
from uuid import uuid4

import pyotp
from sqlalchemy import text

from app.database import Session
from harness import TestClient
from test_enterprise import incident
from test_system import audited, client  # noqa: F401


def session_of(client):
    return sha256(client.cookies.get("dlp_session").encode()).hexdigest()


def age_confirmation(client):
    """The password of this session was entered long ago."""
    with Session() as db:
        db.execute(text("UPDATE sessions SET confirmed=0 WHERE token_hash=:h"), {"h": session_of(client)})
        db.commit()


def idle_for(client, seconds):
    """The person last did something in this session that many seconds ago."""
    with Session() as db:
        db.execute(text("UPDATE sessions SET last_seen=:t WHERE token_hash=:h"), {"t": int(time.time()) - seconds, "h": session_of(client)})
        db.commit()


def idle_seconds(client):
    with Session() as db:
        return int(time.time()) - db.execute(text("SELECT last_seen FROM sessions WHERE token_hash=:h"), {"h": session_of(client)}).scalar()


def test_the_polls_of_an_open_console_do_not_keep_the_session_alive(client):
    """The console marks what it asks by itself (lists on a timer, the counters of the top bar) with X-DLP-Background:
    such a request is checked against the limits, but only a request of the person moves the idle time."""
    idle_for(client, 29 * 60)
    assert client.get("/api/v1/incidents").status_code == 200  # the person opened a page
    assert idle_seconds(client) < 60

    background = {"X-DLP-Background": "1"}
    idle_for(client, 29 * 60)
    for path in ("/api/v1/incidents", "/api/v1/notifications", "/api/v1/auth/me"):
        assert client.get(path, headers=background).status_code == 200, path
    assert idle_seconds(client) >= 29 * 60 - 5, "a poll counted as activity"
    idle_for(client, 31 * 60)  # two more minutes with nobody at the computer
    assert client.get("/api/v1/notifications", headers=background).status_code == 401
    assert client.get("/api/v1/incidents").status_code == 401  # the session has ended for the person too


def test_common_and_guessable_passwords_are_refused(client):
    name = "asvs-" + uuid4().hex[:6]
    body = {"username": name, "name": "Пароли", "role": "admin"}
    for weak in ("Password2026!", "qwerty1234567", "aaaaaaaaaaaaaa", "123456789012", "x-" + name + "-x-2026", "dragon!!2026!"):
        r = client.post("/api/v1/users", json=body | {"password": weak})
        assert r.status_code == 422, (weak, r.text)
    r = client.post("/api/v1/users", json=body | {"password": "Steppe-Wind-Over-Turkestan-7"})
    assert r.status_code == 201, r.text
    user = r.json()
    assert client.post(f"/api/v1/users/{user['id']}/reset-password", json={"new_password": "iloveyou123456"}).status_code == 422
    assert client.post(f"/api/v1/users/{user['id']}/reset-password", json={"new_password": "Caspian-Shore-Morning-42"}).status_code == 200
    assert client.put("/api/v1/settings/agent-protection", json={"password": "football1234"}).status_code == 422


def test_sensitive_actions_need_the_password_again(client):
    found = incident(client)
    evidence = client.post(f"/api/v1/incidents/{found['id']}/evidence", files={"file": ("asvs.txt", b"synthetic")}).json()
    download = f"/api/v1/evidence/{evidence['id']}/download"
    # A fresh sign-in counts as the password entered.
    assert client.get("/api/v1/auth/confirm").json()["confirmed"] is True
    assert client.get(download, params={"reason": "проверка"}).status_code == 200
    other = client.post("/api/v1/users", json={"username": "asvs-" + uuid4().hex[:6], "name": "Другой администратор",
                                               "password": "Steppe-Wind-Over-Turkestan-7", "role": "admin"})
    assert other.status_code == 201, other.text
    recipient = {"name": "ASVS SIEM", "kind": "syslog", "settings": {"address": "127.0.0.1:9", "protocol": "udp", "format": "cef"},
                 "streams": ["audit"], "min_severity": "high"}
    siem = client.post("/api/v1/outbound", json=recipient)
    assert siem.status_code == 201, siem.text

    age_confirmation(client)
    assert client.get("/api/v1/auth/confirm").json()["confirmed"] is False
    r = client.get(download, params={"reason": "проверка"})
    assert r.status_code == 403 and r.json()["reauth_required"] is True, r.text
    for path, body in (("/api/v1/settings/retention/purge", {"confirmation": "DELETE_EXPIRED_DATA"}),
                       ("/api/v1/users", {"username": "asvs-" + uuid4().hex[:6], "name": "X", "password": "Steppe-Wind-Over-Turkestan-7", "role": "admin"}),
                       ("/api/v1/api-tokens", {"name": "ASVS", "permissions": ["read"]}),
                       # an authenticator of the thief's would lock the owner out; a recipient would carry the log away
                       ("/api/v1/auth/mfa/setup", None),
                       ("/api/v1/outbound", recipient)):
        r = client.post(path, json=body)
        assert r.status_code == 403 and r.json().get("reauth_required") is True, (path, r.text)
    for method, path, body in (("PATCH", "/api/v1/users/" + other.json()["id"], {"enabled": False}),
                               ("PATCH", "/api/v1/outbound/" + siem.json()["id"], {"enabled": False}),
                               ("DELETE", "/api/v1/outbound/" + siem.json()["id"], None)):
        r = client.request(method, path, json=body)
        assert r.status_code == 403 and r.json().get("reauth_required") is True, (method, path, r.text)
    assert next(u for u in client.get("/api/v1/users").json() if u["id"] == other.json()["id"])["enabled"] is True
    assert client.put("/api/v1/settings/agent-protection", json={"password": "Steppe-Wind-Over-Turkestan-7"}).json().get("reauth_required") is True

    assert client.post("/api/v1/auth/confirm", json={"password": "wrong-password"}).status_code == 400
    r = client.post("/api/v1/auth/confirm", json={"password": os.environ["DLP_ADMIN_PASSWORD"]})
    assert r.status_code == 200 and r.json()["confirmed"] is True, r.text
    assert client.get(download, params={"reason": "проверка"}).status_code == 200
    assert client.patch("/api/v1/users/" + other.json()["id"], json={"enabled": False}).status_code == 200
    assert client.delete("/api/v1/outbound/" + siem.json()["id"]).status_code == 200
    assert audited("auth.confirmed", "") >= 1 and audited("auth.confirm_failed", "") >= 1
    with Session() as db:  # the wrong confirmation above is not left counting against the next sign-in
        assert db.execute(text("SELECT failures FROM users WHERE username='admin'")).scalar() == 0


def test_five_wrong_confirmations_lock_the_account_and_end_the_session(client):
    name = "asvs-lock-" + uuid4().hex[:6]
    password = "Steppe-Wind-Over-Turkestan-7"
    assert client.post("/api/v1/users", json={"username": name, "name": "Блокировка", "password": password, "role": "admin"}).status_code == 201
    from harness import TestClient
    from app.main import app

    with TestClient(app) as other:
        with Session() as db:  # a temporary password would first have to be changed
            db.execute(text("UPDATE user_security SET must_change_password=:f WHERE user_id=(SELECT id FROM users WHERE username=:u)"), {"f": False, "u": name})
            db.commit()
        assert other.post("/api/v1/auth/login", json={"username": name, "password": password}).status_code == 200
        for attempt in range(4):
            assert other.post("/api/v1/auth/confirm", json={"password": "wrong-" + str(attempt)}).status_code == 400
        r = other.post("/api/v1/auth/confirm", json={"password": "wrong-5"})
        assert r.status_code == 401, r.text
        assert other.get("/api/v1/auth/me").status_code == 401
        assert other.post("/api/v1/auth/login", json={"username": name, "password": password}).status_code == 429


def test_a_wrong_current_password_counts_like_a_wrong_sign_in(client):
    """A stolen session does not guess the password through its change or through new recovery codes either: the fifth
    wrong current password in a row locks the account and ends its sessions, and every attempt is in the audit log."""
    password = "Steppe-Wind-Over-Turkestan-7"
    for path in ("/api/v1/auth/password", "/api/v1/auth/recovery-codes"):
        name = "asvs-guess-" + uuid4().hex[:6]
        made = client.post("/api/v1/users", json={"username": name, "name": "Подбор пароля", "password": password, "role": "admin"})
        assert made.status_code == 201, made.text
        with Session() as db:  # a temporary password would first have to be changed
            db.execute(text("UPDATE user_security SET must_change_password=:f WHERE user_id=:id"), {"f": False, "id": made.json()["id"]})
            db.commit()
        with TestClient() as other:
            assert other.post("/api/v1/auth/login", json={"username": name, "password": password}).status_code == 200
            if path.endswith("recovery-codes"):  # new codes are issued only to an account with MFA
                secret = other.post("/api/v1/auth/mfa/setup").json()["secret"]
                assert other.post("/api/v1/auth/mfa/confirm", json={"otp": pyotp.TOTP(secret).now()}).status_code == 200

            def guess(n):
                return other.post(path, json={"current_password": "guess-" + str(n), "new_password": "Another-Steppe-Wind-Over-Turkestan-8"})

            for attempt in range(4):
                r = guess(attempt)
                assert r.status_code in (400, 403), (path, r.text)
            r = guess(4)
            assert r.status_code == 401, (path, r.text)
            assert other.get("/api/v1/auth/me").status_code == 401
            assert other.post("/api/v1/auth/login", json={"username": name, "password": password}).status_code == 429
        with Session() as db:
            attempts = db.execute(text("SELECT count(*) FROM audit_log WHERE actor=:u AND action='auth.confirm_failed'"), {"u": name}).scalar()
        assert attempts == 5, (path, attempts)
