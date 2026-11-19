"""OWASP ASVS level 2 (ТЗ 2.1, SC-05): common and guessable passwords are refused (2.1.7); the most sensitive actions
need the password entered within the last minutes (3.7.1), and wrong confirmations count as failed sign-ins."""

from uuid import uuid4

from sqlalchemy import text

from app.database import Session
from test_enterprise import incident
from test_system import audited, client  # noqa: F401


def age_confirmation(client):
    """The password of this session was entered long ago."""
    token = client.cookies.get("dlp_session")
    from hashlib import sha256

    with Session() as db:
        db.execute(text("UPDATE sessions SET confirmed=0 WHERE token_hash=:h"), {"h": sha256(token.encode()).hexdigest()})
        db.commit()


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

    age_confirmation(client)
    assert client.get("/api/v1/auth/confirm").json()["confirmed"] is False
    r = client.get(download, params={"reason": "проверка"})
    assert r.status_code == 403 and r.json()["reauth_required"] is True, r.text
    for path, body in (("/api/v1/settings/retention/purge", {"confirmation": "DELETE_EXPIRED_DATA"}),
                       ("/api/v1/users", {"username": "asvs-" + uuid4().hex[:6], "name": "X", "password": "Steppe-Wind-Over-Turkestan-7", "role": "admin"}),
                       ("/api/v1/api-tokens", {"name": "ASVS", "permissions": ["read"]})):
        r = client.post(path, json=body)
        assert r.status_code == 403 and r.json().get("reauth_required") is True, (path, r.text)
    assert client.put("/api/v1/settings/agent-protection", json={"password": "Steppe-Wind-Over-Turkestan-7"}).json().get("reauth_required") is True

    assert client.post("/api/v1/auth/confirm", json={"password": "wrong-password"}).status_code == 400
    r = client.post("/api/v1/auth/confirm", json={"password": __import__("os").environ["DLP_ADMIN_PASSWORD"]})
    assert r.status_code == 200 and r.json()["confirmed"] is True, r.text
    assert client.get(download, params={"reason": "проверка"}).status_code == 200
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
