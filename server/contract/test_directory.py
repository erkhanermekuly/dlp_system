"""The university directory (ТЗ 2.1: AC-01, IG-01, DR-04, PV-01), against a real Active Directory.

Runs when DLP_TEST_LDAP_URL names a test domain controller (a Samba AD DC, see deployment/linux/README.md of the
stand), with DLP_TEST_LDAP_CA (PEM file) and DLP_TEST_LDAP_ADMIN (a command prefix that runs samba-tool on the
controller, to change group membership). The domain TEST.KAZTBU.LOCAL holds:
  DLP-Admins:    ib.aliya, and the nested group IB-Staff with ib.marat
  Server-Admins: srv.admin
  student.one:   in no group
  computers:     PC-ACC-01, PC-ACC-02, PC-LAB-07, SRV-DB01 (enabled), PC-OLD-99 (disabled)
"""

import os
import shlex
import subprocess
from uuid import uuid4

import pytest

from harness import TestClient
from test_system import client, make_agent  # noqa: F401
from test_watch import audited
from app.main import app

URL = os.getenv("DLP_TEST_LDAP_URL", "")
pytestmark = pytest.mark.skipif(not URL, reason="no test domain controller (DLP_TEST_LDAP_URL)")

BASE = "DC=test,DC=kaztbu,DC=local"
PASSWORD = "Stand-User-Pass-1!"


def settings(**changes):
    ca = open(os.environ["DLP_TEST_LDAP_CA"], encoding="ascii").read() if os.getenv("DLP_TEST_LDAP_CA") else ""
    return {
        "enabled": True,
        "url": URL,
        "flavor": "ad",
        "ca_pem": ca,
        "bind_dn": "svc.dlp@test.kaztbu.local",
        "password": "Stand-Bind-Pass-1!",
        "base_dn": BASE,
        "admin_group": "CN=DLP-Admins,CN=Users," + BASE,
        "privileged_groups": ["CN=Server-Admins,CN=Users," + BASE],
        "computers_base": "CN=Computers," + BASE,
    } | changes


def samba(*args):
    command = shlex.split(os.environ["DLP_TEST_LDAP_ADMIN"]) + ["samba-tool", *args]
    subprocess.run(command, check=True, capture_output=True, timeout=60)


def sign_in(name, password=PASSWORD):
    c = TestClient(app)
    r = c.post("/api/v1/auth/login", json={"username": name, "password": password, "otp": ""})
    return c, r


@pytest.fixture
def directory(client):
    r = client.put("/api/v1/directory/settings", json=settings())
    assert r.status_code == 200, r.text
    yield client
    client.put("/api/v1/directory/settings", json=settings(enabled=False))


def test_settings_are_checked(client):
    for bad in ({"url": "http://dc:389"}, {"url": "dc.kaztbu.local"}, {"flavor": "novell"}, {"base_dn": ""}):
        r = client.put("/api/v1/directory/settings", json=settings(**bad))
        assert r.status_code == 422, (bad, r.text)
    r = client.put("/api/v1/directory/settings", json=settings(password=""))
    assert r.status_code in (200, 422)
    saved = client.get("/api/v1/directory/settings").json()
    assert "password" not in saved and "sealed_password" not in saved


def test_sign_in_with_the_domain_password(directory):
    client = directory
    probe = client.post("/api/v1/directory/test").json()
    assert probe["ok"] is True and probe["administrators"] == 2 and probe["computers"] >= 5, probe

    c, r = sign_in("ib.aliya")
    assert r.status_code == 200, r.text
    me = r.json()
    assert me["username"] == "ib.aliya" and me["source"] == "directory" and me["roles"] == ["admin"] and "Users" in me["external_dn"]
    assert c.get("/api/v1/watch/orders").status_code == 200  # a full administrator
    assert c.post("/api/v1/auth/password", json={"current_password": PASSWORD, "new_password": "Something-New-12345"}).status_code == 409
    # Through the nested group, and in the forms people type.
    _, r = sign_in("TEST\\ib.marat")
    assert r.status_code == 200 and r.json()["username"] == "ib.marat", r.text
    _, r = sign_in("ib.marat@test.kaztbu.local")
    assert r.status_code == 200, r.text
    # Not in the group, wrong password, unknown person.
    assert sign_in("student.one")[1].status_code == 401
    assert sign_in("ib.aliya", "wrong-password")[1].status_code == 401
    assert sign_in("nobody-" + uuid4().hex[:6])[1].status_code == 401
    assert audited("auth.directory_user_created", me["id"]) == 1


def test_a_local_account_is_not_taken_over(directory):
    client = directory
    local_password = "Local-Account-Password-123!"
    r = client.post("/api/v1/users", json={"username": "srv.admin", "name": "Локальный srv.admin", "password": local_password, "role": "admin"})
    assert r.status_code in (201, 409), r.text
    # srv.admin is not in DLP-Admins anyway; the point is that the domain is not even asked for a local account.
    assert sign_in("srv.admin")[1].status_code == 401
    c, r = sign_in("srv.admin", local_password)
    assert r.status_code in (200, 403), r.text  # 403: a temporary password must be changed first
    if r.status_code == 200:
        assert r.json()["source"] == "local"


def test_reconciliation_and_privileged_groups(directory):
    client = directory
    identity, _, _ = make_agent(client)
    with_agent = "PC-ACC-01"
    from app.database import Session, Endpoint

    with Session() as db:
        db.get(Endpoint, identity["endpoint_id"]).hostname = with_agent + ".test.kaztbu.local"
        db.commit()
    manual = client.post("/api/v1/server-sessions/accounts", json={"account": "hand.made-" + uuid4().hex[:4], "name": "Вручную"})
    assert manual.status_code == 201, manual.text

    r = client.post("/api/v1/directory/sync")
    assert r.status_code == 200, r.text
    result = r.json()
    assert result["ok"] is True and result["computers"] >= 5
    assert with_agent not in result["no_agent"] and "PC-ACC-02" in result["no_agent"] and "SRV-DB01" in result["no_agent"]
    assert "PC-OLD-99" not in result["no_agent"]  # disabled in the directory: nobody expects an agent there
    assert with_agent + ".test.kaztbu.local" not in result["not_in_directory"]
    assert "srv.admin" in result["privileged_added"] or "srv.admin" in [a["account"] for a in client.get("/api/v1/server-sessions/accounts").json()]
    accounts = {a["account"]: a for a in client.get("/api/v1/server-sessions/accounts").json()}
    assert "srv.admin" in accounts and manual.json()["account"] in accounts
    assert client.get("/api/v1/directory/sync").json()["at"] == result["at"]
    assert audited("directory.synced", "") >= 1


@pytest.mark.skipif(not os.getenv("DLP_TEST_LDAP_ADMIN"), reason="no way to change the test directory")
def test_leaving_the_group_revokes_access(directory):
    client = directory
    c, r = sign_in("ib.marat")
    assert r.status_code == 200, r.text
    samba("group", "removemembers", "IB-Staff", "ib.marat")
    try:
        result = client.post("/api/v1/directory/sync").json()
        assert "ib.marat" in result["administrators_revoked"], result
        assert c.get("/api/v1/auth/me").status_code == 401  # the session ended at once
        assert sign_in("ib.marat")[1].status_code == 401
    finally:
        samba("group", "addmembers", "IB-Staff", "ib.marat")
    # Back in the group: the account switched off in the console stays off until an administrator switches it on.
    assert sign_in("ib.marat")[1].status_code == 401
    user = next(u for u in client.get("/api/v1/users").json() if u["username"] == "ib.marat")
    assert client.patch("/api/v1/users/" + user["id"], json={"enabled": True}).status_code == 200
    assert sign_in("ib.marat")[1].status_code == 200
