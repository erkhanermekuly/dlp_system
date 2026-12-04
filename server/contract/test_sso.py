"""Single sign-on through Keycloak (ТЗ 2.1: AC-01), against a real Keycloak.

Runs when DLP_TEST_OIDC_ISSUER names the test realm of a Keycloak stand built from deployment/keycloak (see
deployment/keycloak/stand-realm.py): client "university-dlp" with secret "Stand-Client-Secret-1", the claim
"groups", and the people
  kc.aliya, kc.marat  in dlp-admins
  kc.student          in no group
  admin               in dlp-admins, a namesake of the local administrator of the console
  kc.otp              in dlp-admins, required to set up its authenticator on a fresh stand
"""

import html
import os
import re
import ssl
import time
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

import pyotp
import pytest

from harness import TestClient, rate_windows
from test_system import client  # noqa: F401
from test_system import audited
from app.main import app

ISSUER = os.getenv("DLP_TEST_OIDC_ISSUER", "")
CA_FILE = os.getenv("DLP_TEST_OIDC_CA", "")
pytestmark = pytest.mark.skipif(not ISSUER, reason="no test identity provider (DLP_TEST_OIDC_ISSUER)")

PASSWORD = "Stand-User-Pass-1!"


def settings(**changes):
    return {
        "enabled": True,
        "issuer": ISSUER,
        "client_id": "university-dlp",
        "secret": "Stand-Client-Secret-1",
        "claim": "groups",
        "value": "dlp-admins",
        "label": "Войти через Keycloak",
        "ca_pem": Path(CA_FILE).read_text(encoding="ascii") if CA_FILE else "",
    } | changes


@pytest.fixture
def sso(client):
    rate_windows.clear()
    r = client.put("/api/v1/sso/settings", json=settings())
    assert r.status_code == 200, r.text
    yield client
    client.put("/api/v1/sso/settings", json=settings(enabled=False, secret=None))


def loopback(c):
    """Keycloak marks its cookies Secure even on http://127.0.0.1: browsers treat the loopback as secure, httpx does not."""
    if urlsplit(ISSUER).scheme == "http":
        for cookie in c.cookies.jar:
            cookie.secure = False


def sign_in(username, password=PASSWORD, tamper=None, second_factor=None):
    """Goes through the provider as a browser would; returns the client and where the console finally sent it."""
    c = TestClient(app, verify=ssl.create_default_context(cafile=CA_FILE)) if CA_FILE else TestClient(app)
    r = c.get("/api/v1/auth/sso/start", follow_redirects=False)
    assert r.status_code == 302, r.text
    to = r.headers["location"]
    if to.startswith("/"):
        return c, to
    assert to.startswith(ISSUER + "/protocol/openid-connect/auth?")
    query = parse_qs(urlsplit(to).query)
    assert query["code_challenge_method"] == ["S256"] and query["nonce"] and query["state"] and query["client_id"] == ["university-dlp"]
    page = c.get(to)
    assert page.status_code == 200, page.text
    loopback(c)
    form = re.search(r'<form[^>]*id="kc-form-login"[^>]*>', page.text) or re.search(r'<form[^>]*action="[^"]*login-actions[^"]*"[^>]*>', page.text)
    assert form, page.text[:2000]
    action = html.unescape(re.search(r'action="([^"]+)"', form.group(0)).group(1))
    r = c.post(action, data={"username": username, "password": password, "credentialId": ""}, follow_redirects=False)
    loopback(c)
    if second_factor:
        r = second_factor(c, r)
    if r.status_code != 302:
        return c, None  # the provider kept the person on its own page: a wrong password
    back = r.headers["location"]
    assert back.startswith(str(c.base_url).rstrip("/") + "/api/v1/auth/sso/callback?"), back
    if tamper:
        back = tamper(back)
    r = c.get(back, follow_redirects=False)
    assert r.status_code == 302, r.text
    return c, r.headers["location"]


def asks_password(c):
    """Whether the provider shows its sign-in page to this browser, or sends it straight back to the console."""
    to = c.get("/api/v1/auth/sso/start", follow_redirects=False).headers["location"]
    r = c.get(to, follow_redirects=False)
    if r.status_code == 302:
        assert "/api/v1/auth/sso/callback?" in r.headers["location"]
        return False
    assert r.status_code == 200 and 'id="kc-form-login"' in r.text
    return True


def keycloak_form(page, identifier):
    assert page.status_code == 200, page.status_code
    form = re.search(r'<form[^>]*\bid="' + re.escape(identifier) + r'"[^>]*>', page.text)
    assert form, identifier
    action = html.unescape(re.search(r'action="([^"]+)"', form.group(0)).group(1))
    assert action.startswith(ISSUER + "/login-actions/")
    return action


def test_settings_are_checked(client):
    for bad in ({"issuer": "http://sso.kaztbu.edu.kz/realms/kaztbu"}, {"issuer": "sso.kaztbu.edu.kz"}, {"client_id": ""}, {"value": ""},
                {"label": "x" * 61}):
        r = client.put("/api/v1/sso/settings", json=settings(**bad))
        assert r.status_code == 422, (bad, r.text)
    r = client.put("/api/v1/sso/settings", json=settings(enabled=False))
    assert r.status_code == 200, r.text
    saved = client.get("/api/v1/sso/settings").json()
    assert "secret" not in saved and "sealed_secret" not in saved and saved["has_secret"] is True
    assert saved["redirect_uri"].endswith("/api/v1/auth/sso/callback")
    assert "Stand-Client-Secret-1" not in str(client.get("/api/v1/audit-log", params={"q": "sso"}).json())
    # Switched off: no button, and the start sends the browser back with the reason.
    assert TestClient(app).get("/api/v1/auth/sso").json() == {"enabled": False, "label": "Войти через Keycloak"}
    assert sign_in("kc.aliya")[1] == "/?sso_error=off"


def test_sign_in_through_keycloak(sso):
    client = sso
    if CA_FILE:
        # An isolated TLS provider uses a private CA. The server should require that trust explicitly.
        assert client.put("/api/v1/sso/settings", json=settings(ca_pem="")).status_code == 200
        probe = client.post("/api/v1/sso/test")
        assert probe.status_code == 200 and probe.json()["ok"] is False, probe.text
        assert client.put("/api/v1/sso/settings", json=settings()).status_code == 200
    probe = client.post("/api/v1/sso/test").json()
    assert probe["ok"] is True and probe["end_session_endpoint"].startswith(ISSUER), probe
    assert TestClient(app).get("/api/v1/auth/sso").json() == {"enabled": True, "label": "Войти через Keycloak"}

    c, landed = sign_in("kc.aliya")
    assert landed == "/"
    me = c.get("/api/v1/auth/me").json()
    assert me["username"] == "kc.aliya" and me["name"] == "Алия Сейткали" and me["source"] == "sso" and me["roles"] == ["admin"]
    assert me["mfa_required"] is False  # the provider asks for the second factor
    assert c.get("/api/v1/audit-log").status_code == 200
    assert c.post("/api/v1/auth/password", json={"current_password": PASSWORD, "new_password": "Something-New-12345"}).status_code == 409
    assert audited("auth.sso_user_created", me["id"]) == 1
    # The password of the provider is not a password of the console.
    assert TestClient(app).post("/api/v1/auth/login", json={"username": "kc.aliya", "password": PASSWORD, "otp": ""}).status_code == 401

    # While the provider's session lasts, the same browser comes back without a password.
    assert asks_password(c) is False
    # Leaving the console ends the provider's session too, without asking the person again.
    out = c.post("/api/v1/auth/logout").json()
    to = urlsplit(out["sso_logout_url"])
    query = parse_qs(to.query)
    assert out["sso_logout_url"].startswith(ISSUER + "/protocol/openid-connect/logout?")
    assert query["client_id"] == ["university-dlp"] and query["post_logout_redirect_uri"][0].endswith("/") and query["id_token_hint"]
    assert c.get("/api/v1/auth/me").status_code == 401
    r = c.get(out["sso_logout_url"], follow_redirects=False)
    assert r.status_code == 302 and r.headers["location"] == query["post_logout_redirect_uri"][0], r.text[:500]
    assert asks_password(c) is True

    # A second sign-in finds the same account.
    c, landed = sign_in("kc.aliya")
    assert landed == "/" and c.get("/api/v1/auth/me").json()["id"] == me["id"]
    assert audited("auth.sso_user_created", me["id"]) == 1


def test_who_is_not_let_in(sso):
    client = sso
    assert sign_in("kc.student")[1] == "/?sso_error=not_admin"  # not in the group
    assert sign_in("admin")[1] == "/?sso_error=conflict"  # the local administrator is never taken over
    assert sign_in("kc.marat", "wrong-password")[1] is None  # Keycloak keeps the person on its page
    # A forged or replayed answer: another state.
    assert sign_in("kc.marat", tamper=lambda url: re.sub(r"state=[^&]+", "state=forged", url))[1] == "/?sso_error=expired"
    # The callback without the cookie of its start.
    assert TestClient(app).get("/api/v1/auth/sso/callback?state=x&code=y", follow_redirects=False).headers["location"] == "/?sso_error=expired"
    # The provider's refusal (the person cancelled).
    c = TestClient(app)
    c.get("/api/v1/auth/sso/start", follow_redirects=False)
    r = c.get("/api/v1/auth/sso/callback?error=access_denied&state=x", follow_redirects=False)
    assert r.headers["location"] == "/?sso_error=refused"

    # An account switched off in the console stays off, whatever the provider says.
    c, landed = sign_in("kc.marat")
    assert landed == "/"
    marat = c.get("/api/v1/auth/me").json()
    assert client.patch("/api/v1/users/" + marat["id"], json={"enabled": False}).status_code == 200
    assert sign_in("kc.marat")[1] == "/?sso_error=disabled"
    assert client.patch("/api/v1/users/" + marat["id"], json={"enabled": True}).status_code == 200
    local_admin = next(u for u in client.get("/api/v1/users").json() if u["username"] == "admin")
    assert local_admin["source"] == "local" and audited("auth.sso_conflict", local_admin["id"]) >= 1


@pytest.mark.skipif(os.getenv("DLP_TEST_OIDC_OTP_ENROLLMENT") != "1", reason="requires a fresh OTP account in Keycloak")
def test_keycloak_requires_otp_before_opening_a_session(sso):
    otp = None
    enrolled_at = 0.0

    def configure(c, page):
        nonlocal otp, enrolled_at
        assert c.get("/api/v1/auth/me").status_code == 401
        if page.is_redirect:
            location = page.headers["location"]
            assert location.startswith(ISSUER + "/login-actions/")
            page = c.get(location, follow_redirects=False)
        manual = re.search(r'<a href="([^"]+)" id="mode-manual"', page.text)
        assert manual, "Keycloak did not offer manual authenticator setup"
        link = html.unescape(manual.group(1))
        assert link.startswith(ISSUER + "/login-actions/")
        page = c.get(link, follow_redirects=False)
        action = keycloak_form(page, "kc-totp-settings-form")
        encoded = re.search(r'<span id="kc-totp-secret-key">([^<]+)</span>', page.text)
        raw = re.search(r'<input[^>]*name="totpSecret" value="([^"]+)"', page.text)
        assert encoded and raw, "Keycloak did not render the authenticator enrollment fields"
        otp = pyotp.TOTP("".join(html.unescape(encoded.group(1)).split()))
        enrolled_at = time.time()
        return c.post(action, data={"totp": otp.at(enrolled_at), "totpSecret": html.unescape(raw.group(1)),
                                    "userLabel": "Contract test", "mode": "manual"}, follow_redirects=False)

    def challenge(c, page):
        assert c.get("/api/v1/auth/me").status_code == 401
        action = keycloak_form(page, "kc-otp-login-form")
        return c.post(action, data={"otp": otp.now()}, follow_redirects=False)

    c, landed = sign_in("kc.otp", second_factor=configure)
    assert landed == "/"
    me = c.get("/api/v1/auth/me").json()
    assert me["username"] == "kc.otp" and me["source"] == "sso" and me["mfa_required"] is False
    # Keycloak has already consumed the enrollment code. Sign in with a code from the next time step.
    next_step = (int(enrolled_at) // otp.interval + 1) * otp.interval
    time.sleep(max(0, next_step + 0.2 - time.time()))

    c, landed = sign_in("kc.otp", second_factor=challenge)
    assert landed == "/" and c.get("/api/v1/auth/me").json()["id"] == me["id"]
