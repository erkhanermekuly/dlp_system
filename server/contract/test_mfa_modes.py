"""Two-step sign-in and the installation-wide MFA mode (required / optional / off)."""

import os
import time

import pyotp
from sqlalchemy import text

import app.main as main
from app.database import Session
from test_enterprise import user
from test_system import client  # noqa: F401  (fixture)


def sign_in_admin(client):
    credentials = {"username": "admin", "password": os.environ["DLP_ADMIN_PASSWORD"]}
    assert client.post("/api/v1/auth/login", json=credentials).status_code == 200


def with_mfa(client):
    """A new analyst with MFA turned on; returns (username, password). Leaves the client signed out."""
    name, password, _ = user(client)
    client.post("/api/v1/auth/logout")
    assert client.post("/api/v1/auth/login", json={"username": name, "password": password}).status_code == 200
    secret = client.post("/api/v1/auth/mfa/setup").json()["secret"]
    assert client.post("/api/v1/auth/mfa/confirm", json={"otp": pyotp.TOTP(secret).now()}).status_code == 200
    client.post("/api/v1/auth/logout")
    return name, password


def test_sign_in_asks_for_the_code_only_when_the_account_has_mfa(client):
    plain, plain_password, _ = user(client)
    name, password = with_mfa(client)

    # Right password, no code yet: the console is told to ask for it. This is not a failed attempt,
    # so repeating it never locks the account.
    for _ in range(7):
        step = client.post("/api/v1/auth/login", json={"username": name, "password": password})
        assert step.status_code == 401 and step.json()["mfa_required"] is True
        assert "dlp_session" not in step.cookies
    assert client.get("/api/v1/auth/me").status_code == 401

    # A wrong password says nothing about MFA, and a wrong code is an ordinary failure.
    wrong = client.post("/api/v1/auth/login", json={"username": name, "password": "Wrong-Password-000000!"})
    assert wrong.status_code == 401 and "mfa_required" not in wrong.json()
    bad_code = client.post("/api/v1/auth/login", json={"username": name, "password": password, "otp": "000000"})
    assert bad_code.status_code == 401 and "mfa_required" not in bad_code.json()

    # An account without MFA signs in with the password alone.
    assert client.post("/api/v1/auth/login", json={"username": plain, "password": plain_password}).status_code == 200


def test_mfa_switched_off_is_neither_required_nor_offered(client, monkeypatch):
    protected, protected_password = with_mfa(client)
    monkeypatch.setattr(main, "MFA_MODE", "off")
    monkeypatch.setattr(main, "MFA_REQUIRED", False)

    sign_in_admin(client)
    me = client.get("/api/v1/auth/me").json()
    assert me["mfa_available"] is False and me["mfa_required"] is False
    # A privileged account works without MFA and cannot start setting it up.
    assert client.get("/api/v1/endpoints").status_code == 200
    assert client.post("/api/v1/auth/mfa/setup").status_code == 409
    assert client.post("/api/v1/auth/mfa/confirm", json={"otp": "123456"}).status_code == 409
    codes = client.post("/api/v1/auth/recovery-codes", json={"current_password": os.environ["DLP_ADMIN_PASSWORD"]})
    assert codes.status_code == 409
    status = client.get("/api/v1/operations/status").json()
    assert status["mfa_mode"] == "off" and status["mfa_required"] is False
    client.post("/api/v1/auth/logout")

    # Switching the installation off does not weaken an account that had turned MFA on.
    step = client.post("/api/v1/auth/login", json={"username": protected, "password": protected_password})
    assert step.status_code == 401 and step.json()["mfa_required"] is True


def test_default_mode_follows_require_mfa(client):
    assert main.MFA_MODE in ("required", "optional")
    assert main.MFA_REQUIRED == (main.MFA_MODE == "required")
    assert client.get("/api/v1/auth/me").json()["mfa_available"] is True


def test_a_code_whose_step_has_just_ended_is_taken_once(client):
    """RFC 6238, 5.2: a code read in the last seconds of its 30-second step arrives in the next one and is still taken,
    once: the step it belongs to becomes the last one used, so the same code is refused and the next one works."""
    name, password, user_id = user(client)
    client.post("/api/v1/auth/logout")
    assert client.post("/api/v1/auth/login", json={"username": name, "password": password}).status_code == 200
    secret = client.post("/api/v1/auth/mfa/setup").json()["secret"]
    totp = pyotp.TOTP(secret)
    # The checks below take a few seconds: they must all fall in one step, or "the previous one" moves.
    if time.time() % 30 > 22:
        time.sleep(30 - time.time() % 30 + 0.5)
    step = int(time.time() // 30)
    late = totp.at((step - 1) * 30)
    assert client.post("/api/v1/auth/mfa/confirm", json={"otp": late}).status_code == 200
    client.post("/api/v1/auth/logout")
    credentials = {"username": name, "password": password}
    assert client.post("/api/v1/auth/login", json=credentials | {"otp": late}).status_code == 401  # already used
    assert client.post("/api/v1/auth/login", json=credentials | {"otp": totp.at(step * 30)}).status_code == 200
    client.post("/api/v1/auth/logout")

    # At sign-in as well: the last code used was a minute ago, the one of the step just ended works, once.
    with Session() as db:
        db.execute(text("UPDATE users SET last_totp=:s WHERE id=:id"), {"s": step - 2, "id": user_id})
        db.commit()
    assert client.post("/api/v1/auth/login", json=credentials | {"otp": late}).status_code == 200
    with Session() as db:
        assert db.execute(text("SELECT last_totp FROM users WHERE id=:id"), {"id": user_id}).scalar() == step - 1
    client.post("/api/v1/auth/logout")
    assert client.post("/api/v1/auth/login", json=credentials | {"otp": late}).status_code == 401
    assert client.post("/api/v1/auth/login", json=credentials | {"otp": totp.at((step - 2) * 30)}).status_code == 401  # two steps old
