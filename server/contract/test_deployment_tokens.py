"""Tokens for mass installation (ТЗ 2.1, acceptance test 2: the agent is installed by group policy on 50 stations
without anybody at them).

A package rolled out by group policy cannot carry a token per computer. A deployment token registers a number of
computers within its term: one registration takes one use, the token is refused once nothing is left, its term has
ended or the officer has revoked it. The one-time token of an hour stays the default (AG-02).
"""

import hashlib
import secrets
import threading
import time
from uuid import uuid4

import httpx
from sqlalchemy import select

import harness
from app.database import Audit, Endpoint, Enrollment, Session
from app.main import rate_windows
from test_system import client  # noqa: F401
from test_system import audited

REFUSED = "Регистрационный токен недействителен"


def issue(c, department, **more):
    r = c.post("/api/v1/enrollment-tokens", json={"department": department} | more)
    assert r.status_code == 200, r.text
    return r.json()


def enroll(c, token, **more):
    return c.post("/api/v1/agents/enroll", json={"token": token, "hostname": "GPO-" + uuid4().hex[:8]} | more)


def in_force(c, token_id):
    return next((t for t in c.get("/api/v1/enrollment-tokens").json() if t["id"] == token_id), None)


def registered(department):
    with Session() as db:
        return list(db.scalars(select(Endpoint).where(Endpoint.department == department)))


def test_the_one_time_token_stays_the_default(client):
    department = "Один компьютер " + uuid4().hex[:6]
    issued = issue(client, department)
    assert issued["expires_in"] == 3600 and issued["single_use"] is True and issued["max_uses"] == 1
    listed = in_force(client, issued["id"])
    assert listed["single_use"] is True and listed["uses_left"] == 1 and listed["department"] == department and listed["created_by"] == "admin"
    assert "token" not in listed  # the token is shown once, when it is issued
    assert enroll(client, issued["token"]).status_code == 201
    again = enroll(client, issued["token"])
    assert again.status_code == 401 and again.json()["detail"] == REFUSED
    assert in_force(client, issued["id"]) is None and len(registered(department)) == 1


def test_a_deployment_token_registers_fifty_stations_and_not_one_more(client):
    department = "Аудитории " + uuid4().hex[:6]
    for wrong in ({"max_uses": 0}, {"max_uses": 1001}, {"valid_hours": 0}, {"valid_hours": 721}):
        assert client.post("/api/v1/enrollment-tokens", json={"department": department} | wrong).status_code == 422
    issued = issue(client, department, group="Аудитория 12", max_uses=50, valid_hours=72)
    assert issued["expires_in"] == 72 * 3600 and issued["single_use"] is False and issued["max_uses"] == 50
    hosts = {}
    for n in range(50):
        if n % 10 == 0:
            rate_windows.clear()  # the stations of a real rollout come from fifty addresses, the test from one
        hostname = f"AUD12-{n:02d}-" + uuid4().hex[:4]
        r = enroll(client, issued["token"], hostname=hostname)
        assert r.status_code == 201, r.text
        hosts[r.json()["endpoint_id"]] = hostname
        if n == 0:
            listed = in_force(client, issued["id"])
            assert (listed["uses"], listed["uses_left"], listed["max_uses"], listed["group"]) == (1, 49, 50, "Аудитория 12")
    rate_windows.clear()
    one_more = enroll(client, issued["token"])
    assert one_more.status_code == 401 and one_more.json()["detail"] == REFUSED
    assert in_force(client, issued["id"]) is None  # nothing is left of it

    stations = registered(department)
    assert {e.id: e.hostname for e in stations} == hosts and {e.group for e in stations} == {"Аудитория 12"}
    # Every registration is audited with the name of the computer.
    with Session() as db:
        rows = list(db.scalars(select(Audit).where(Audit.action == "agent.enrolled", Audit.target.in_(list(hosts)))))
    assert {row.target: row.details["hostname"] for row in rows} == hosts


def test_a_lost_answer_does_not_take_another_use(client):
    department = "Повтор " + uuid4().hex[:6]
    issued = issue(client, department, max_uses=2, valid_hours=2)
    first = {"agent_key": secrets.token_hex(32), "hostname": "RETRY-A"}
    a = enroll(client, issued["token"], **first)
    assert a.status_code == 201 and a.json()["agent_token"] == first["agent_key"]
    repeated = enroll(client, issued["token"], **first)  # the same computer asks again: its answer was lost
    assert repeated.status_code == 201 and repeated.json()["endpoint_id"] == a.json()["endpoint_id"]
    assert in_force(client, issued["id"])["uses"] == 1
    b = enroll(client, issued["token"], agent_key=secrets.token_hex(32), hostname="RETRY-B")
    assert b.status_code == 201 and b.json()["endpoint_id"] != a.json()["endpoint_id"]
    assert enroll(client, issued["token"], agent_key=secrets.token_hex(32), hostname="RETRY-C").status_code == 401
    # The computers it has registered still get their registration back.
    assert enroll(client, issued["token"], **first).json()["endpoint_id"] == a.json()["endpoint_id"]
    assert len(registered(department)) == 2


def test_a_token_ends_with_its_term_or_when_it_is_revoked(client):
    department = "Срок " + uuid4().hex[:6]
    expiring = issue(client, department, max_uses=5, valid_hours=1)
    assert enroll(client, expiring["token"]).status_code == 201
    with Session() as db:
        db.get(Enrollment, hashlib.sha256(expiring["token"].encode()).hexdigest()).expires = int(time.time()) - 1
        db.commit()
    late = enroll(client, expiring["token"])
    assert late.status_code == 401 and late.json()["detail"] == REFUSED
    assert in_force(client, expiring["id"]) is None

    revoked = issue(client, department, max_uses=5, valid_hours=720)
    kept = enroll(client, revoked["token"])
    assert kept.status_code == 201
    r = client.post("/api/v1/enrollment-tokens/" + revoked["id"] + "/revoke")
    assert r.status_code == 200 and r.json() == {"ok": True}
    refused = enroll(client, revoked["token"])
    assert refused.status_code == 401 and refused.json()["detail"] == REFUSED
    assert in_force(client, revoked["id"]) is None
    # The computer it registered before stays registered.
    headers = {"Authorization": "Bearer " + kept.json()["agent_token"]}
    assert client.post("/api/v1/agents/heartbeat", headers=headers, json={"username": "user"}).status_code == 200
    assert client.post("/api/v1/enrollment-tokens/" + revoked["id"] + "/revoke").status_code == 200  # revoking twice changes nothing
    assert audited("agent.token_revoked", department) == 1 and audited("agent.token_created", department) == 2
    assert client.post("/api/v1/enrollment-tokens/" + str(uuid4()) + "/revoke").status_code == 404
    assert len(registered(department)) == 2


def test_stations_that_come_at_once_do_not_exceed_the_token(client):
    department = "Одновременно " + uuid4().hex[:6]
    issued = issue(client, department, max_uses=5, valid_hours=1)
    answers = []
    ready = threading.Barrier(12)

    def station(n):
        with httpx.Client(base_url=harness.start(), timeout=120) as agent:
            ready.wait()
            answers.append(agent.post("/api/v1/agents/enroll", json={"token": issued["token"], "hostname": f"RACE-{n:02d}"}).status_code)

    threads = [threading.Thread(target=station, args=(n,)) for n in range(12)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    # The stations that came too late meet the token used up (401) or lose the last use to another (409).
    assert answers.count(201) == 5 and set(answers) <= {201, 401, 409}, answers
    assert len(registered(department)) == 5
    with Session() as db:
        row = db.scalar(select(Enrollment).where(Enrollment.id == issued["id"]))
        assert row.uses == 5 and row.used is True
