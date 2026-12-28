"""Rollout of agent updates by stages and automatic stop of a failing one (ТЗ 2.1, AG-07; acceptance test 18).

A signed release is offered to the computers of the device groups the officer chose and widens stage by stage. The
agents report what became of the update; «rolled_back» says the new version did not start and the agent restored
the previous one. When enough computers report a failed or rolled back update, the server stops the rollout by
itself, raises an operational alert and writes it to the audit log; the officer may start the rollout again.
"""

import base64
import hashlib
import json
import random
from uuid import uuid4

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from sqlalchemy import select

from app.database import OperationalAlert, Session
from app.platform import canonical
from test_operations import run_monitor
from test_system import client  # noqa: F401
from test_system import audited


def signer(monkeypatch):
    key = ec.generate_private_key(ec.SECP256R1())
    public = key.public_key().public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo).decode()
    monkeypatch.setenv("DLP_RELEASE_PUBLIC_KEY", public)
    return key


def upload(c, key):
    """A signed release of a version nobody runs yet; returns its identifier and version."""
    version = f"8.{random.randrange(1, 10**6)}.{random.randrange(10**6)}"
    package = ("Synthetic agent package " + version).encode()
    manifest = {"version": version, "sha256": hashlib.sha256(package).hexdigest(), "size": len(package), "platform": "win-x64"}
    signature = base64.b64encode(key.sign(canonical(manifest), ec.ECDSA(hashes.SHA256()))).decode()
    r = c.post("/api/v1/agent-releases", data={"manifest": json.dumps(manifest), "signature": signature}, files={"file": ("agent.exe", package)})
    assert r.status_code == 201, r.text
    return r.json()["id"], version


def computer(c, department, group):
    """A computer of a device group whose agent runs version 1.0.0."""
    token = c.post("/api/v1/enrollment-tokens", json={"department": department, "group": group}).json()["token"]
    r = c.post("/api/v1/agents/enroll", json={"token": token, "hostname": "UPD-" + uuid4().hex[:6], "agent_version": "1.0.0"})
    assert r.status_code == 201, r.text
    return r.json()["endpoint_id"], {"Authorization": "Bearer " + r.json()["agent_token"]}


def change(c, release, **body):
    return c.patch("/api/v1/agent-releases/" + release, json=body)


def offered(c, headers):
    r = c.get("/api/v1/agents/update", headers=headers)
    assert r.status_code == 200, r.text
    return (r.json()["update"] or {}).get("id")


def state(c, release):
    return next(r for r in c.get("/api/v1/agent-releases").json() if r["id"] == release)


def report(c, headers, version, status, message=""):
    return c.post("/api/v1/agents/update-status", headers=headers, json={"version": version, "status": status, "message": message})


def alert(release):
    with Session() as db:
        found = db.scalar(select(OperationalAlert).where(OperationalAlert.key == "release:" + release))
        return (found.status, found.kind, found.severity) if found else None


def test_a_release_goes_to_the_groups_chosen_and_widens_by_stages(client, monkeypatch):
    key = signer(monkeypatch)
    department, pilot, rest = "Обновления " + uuid4().hex[:6], "Пилот " + uuid4().hex[:6], "Остальные " + uuid4().hex[:6]
    first, first_headers = computer(client, department, pilot)
    second, second_headers = computer(client, department, rest)
    release, version = upload(client, key)
    fresh = state(client, release)
    assert fresh["enabled"] is False and fresh["groups"] == [] and fresh["failure_threshold"] == 3 and fresh["paused_at"] == ""

    # Stage one: the pilot group only.
    assert change(client, release, groups=[pilot, "Нет такой группы " + uuid4().hex]).status_code == 422
    assert change(client, release).status_code == 422  # nothing to change
    assert change(client, release, groups=[pilot]).json() == {"ok": True}
    assert offered(client, first_headers) is None  # the rollout is not started yet
    assert change(client, release, enabled=True).json() == {"ok": True}
    assert offered(client, first_headers) == release and offered(client, second_headers) is None
    assert client.get("/api/v1/agents/update/" + release + "/package", headers=first_headers).status_code == 200
    assert client.get("/api/v1/agents/update/" + release + "/package", headers=second_headers).status_code == 404
    staged = state(client, release)
    assert staged["groups"] == [pilot] and staged["rollout"] == {"in_scope": 1, "installed": 0, "failed": 0, "rolled_back": 0}

    # The pilot computer installs the release and says so; its agent now runs the version.
    assert report(client, first_headers, version, "installed", "Service restarted").status_code == 200
    assert client.post("/api/v1/agents/heartbeat", headers=first_headers, json={"username": "user", "agent_version": version}).status_code == 200
    assert offered(client, first_headers) is None

    # Stage two: the officer adds the next group; an empty list is every computer.
    assert change(client, release, groups=[pilot, rest]).status_code == 200
    assert offered(client, second_headers) == release
    assert state(client, release)["rollout"] == {"in_scope": 2, "installed": 1, "failed": 0, "rolled_back": 0}
    assert change(client, release, groups=[]).status_code == 200
    everywhere = state(client, release)
    assert everywhere["groups"] == [] and everywhere["rollout"]["in_scope"] >= 2 and everywhere["enabled"] is True
    assert audited("release.rollout_changed", release) == 4
    assert change(client, release, enabled=False).status_code == 200
    assert offered(client, second_headers) is None
    assert change(client, str(uuid4()), enabled=True).status_code == 404


def test_an_agent_ordered_away_gets_the_update_it_needs_whatever_the_stage(client, monkeypatch):
    """An agent that is too old to remove itself is updated first — also one whose registration was revoked, and also
    outside the groups of the current stage. Without an order nothing changes for either."""
    key = signer(monkeypatch)
    department, pilot, rest = "Удаление " + uuid4().hex[:6], "Пилот " + uuid4().hex[:6], "Остальные " + uuid4().hex[:6]
    computer(client, department, pilot)
    device, headers = computer(client, department, rest)
    release, version = upload(client, key)
    assert change(client, release, groups=[pilot], enabled=True).status_code == 200
    package = "/api/v1/agents/update/" + release + "/package"
    endpoint = "/api/v1/endpoints/" + device
    assert offered(client, headers) is None and client.get(package, headers=headers).status_code == 404
    assert client.post("/api/v1/agents/heartbeat", headers=headers, json={"agent_version": "0.9.16"}).status_code == 200
    assert client.post(endpoint + "/unregister", json={"reason": "Компьютер списан"}).status_code == 200
    assert client.get("/api/v1/agents/update", headers=headers).status_code == 401

    ordered = client.post(endpoint + "/allow-uninstall", json={})
    assert ordered.status_code == 200 and ordered.json()["removal_state"] == "needs_update", ordered.text
    assert client.get("/api/v1/agents/policy", headers=headers).json()["protection"]["remove_pending"] is False
    assert offered(client, headers) == release and client.get(package, headers=headers).status_code == 200
    assert report(client, headers, version, "installed").status_code == 200
    beat = {"agent_version": version, "capabilities": ["selfprotect.console_uninstall"]}
    assert client.post("/api/v1/agents/heartbeat", headers=headers, json=beat).status_code == 200
    assert client.get(endpoint).json()["removal_state"] == "waiting"
    assert client.get("/api/v1/agents/policy", headers=headers).json()["protection"]["remove_pending"] is True
    assert client.post("/api/v1/agents/uninstall/claim", headers=headers, json={}).status_code == 200
    assert change(client, release, enabled=False).status_code == 200


def test_a_failing_rollout_stops_by_itself_and_the_officer_resumes_it(client, monkeypatch):
    key = signer(monkeypatch)
    department, group = "Сбой обновления " + uuid4().hex[:6], "Стенд " + uuid4().hex[:6]
    computers = [computer(client, department, group) for _ in range(4)]
    (one, one_headers), (two, two_headers), (three, three_headers), (four, four_headers) = computers
    release, version = upload(client, key)
    assert change(client, release, failure_threshold=0).status_code == 422
    assert change(client, release, groups=[group], failure_threshold=2, enabled=True).status_code == 200
    assert state(client, release)["failure_threshold"] == 2

    # The new version did not start on the first computer: its agent restored the previous one and says so.
    assert report(client, one_headers, version, "exploded").status_code == 422
    said = "Служба не запустилась за 60 секунд, возвращена версия 1.0.0"
    assert report(client, one_headers, version, "rolled_back", said).status_code == 200
    card = client.get("/api/v1/endpoints/" + one).json()["update_state"]
    assert card["version"] == version and card["status"] == "rolled_back" and card["message"] == said and card["at"]
    running = state(client, release)
    assert running["enabled"] is True and running["rollout"] == {"in_scope": 4, "installed": 0, "failed": 0, "rolled_back": 1}
    assert [(p["endpoint_id"], p["status"], p["message"]) for p in running["problems"]] == [(one, "rolled_back", said)]
    # That computer is not offered the release again; the others still are.
    assert offered(client, one_headers) is None and offered(client, two_headers) == release
    # The next check for updates of the same computer does not undo what happened there.
    assert report(client, one_headers, version, "verified").status_code == 200
    assert state(client, release)["rollout"]["rolled_back"] == 1

    # The second failing computer reaches the threshold: the server stops the rollout by itself.
    assert report(client, two_headers, version, "failed", "Installation failed; previous executable restored").status_code == 200
    paused = state(client, release)
    assert paused["enabled"] is False and paused["paused_at"] and paused["rollout"] == {"in_scope": 4, "installed": 0, "failed": 1, "rolled_back": 1}
    assert offered(client, three_headers) is None
    assert client.get("/api/v1/agents/update/" + release + "/package", headers=three_headers).status_code == 404
    assert audited("release.paused", release) == 1
    run_monitor()
    assert alert(release) == ("open", "release_paused", "high")
    listed = client.get("/api/v1/operations/alerts?kind=release_paused&status=active").json()["items"]
    assert [a["details"]["version"] for a in listed if a["details"]["release_id"] == release] == [version]

    # The officer starts the rollout again: the alert goes, the failures are counted anew, everybody is offered it.
    assert change(client, release, enabled=True).status_code == 200
    resumed = state(client, release)
    assert resumed["enabled"] is True and resumed["paused_at"] == "" and resumed["rollout"] == {"in_scope": 4, "installed": 0, "failed": 0, "rolled_back": 0}
    assert offered(client, one_headers) == release and offered(client, three_headers) == release
    run_monitor()
    assert alert(release)[0] == "resolved"
    assert report(client, three_headers, version, "failed", "Disk full").status_code == 200
    assert state(client, release)["enabled"] is True  # one failure of this run is below the threshold
    assert report(client, three_headers, version, "failed", "Disk full").status_code == 200
    assert state(client, release)["enabled"] is True  # the same computer failing twice is still one computer
    assert report(client, four_headers, version, "rolled_back", "Did not start").status_code == 200
    again = state(client, release)
    assert again["enabled"] is False and again["paused_at"] and audited("release.paused", release) == 2

    # The officer ends the rollout instead: the pause is over as well, and nothing stays alarmed.
    assert change(client, release, enabled=False).status_code == 200
    assert state(client, release)["paused_at"] == ""
    run_monitor()
    assert alert(release)[0] == "resolved"
    # A report about a version that is no release is kept on the card of the computer, as before.
    assert report(client, four_headers, "0.0.1", "failed", "manual").status_code == 200
    assert client.get("/api/v1/endpoints/" + four).json()["update_state"]["version"] == "0.0.1"
