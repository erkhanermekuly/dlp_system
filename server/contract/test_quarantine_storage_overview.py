"""Fleet quarantine capacity describes measurements and missing data without exposing files."""

from datetime import datetime, timedelta, timezone
from uuid import uuid4

import httpx
from sqlalchemy import text

from app.database import Session
from test_quarantine_storage_alerts import GIB, HEALTHY, MIB, VERSION, report, retire
from test_system import client  # noqa: F401


STORAGE = "/api/v1/quarantine/storage"


def test_storage_overview_filters_windows_endpoints_and_preserves_measurements(client):
    suffix = uuid4().hex[:8]
    department = f"Склад карантина {suffix}"
    quota_limited = HEALTHY | {"used_bytes": 3 * GIB}
    disk_limited = HEALTHY | {"disk_free_bytes": 576 * MIB}
    old_sample = HEALTHY | {"used_bytes": 2 * GIB, "disk_free_bytes": 256 * MIB, "disk_reserve_bytes": 128 * MIB}
    specimens = {
        "Healthy": HEALTHY,
        "Quota": quota_limited,
        "Disk": disk_limited,
        "Stale": old_sample,
        "Unknown": None,
        "Linux": disk_limited,
        "Disabled": disk_limited,
        "Unregistered": disk_limited,
    }
    issued = client.post("/api/v1/enrollment-tokens", json={"department": department, "max_uses": len(specimens)})
    assert issued.status_code == 200, issued.text
    token = issued.json()["token"]
    host = {}
    endpoints = {}

    def storage(**params):
        response = client.get(STORAGE, params={"q": department.upper()} | params)
        assert response.status_code == 200, response.text
        return response.json()

    try:
        for name, sample in specimens.items():
            host[name] = f"QStorage-{name}-{suffix}"
            operating_system = "Ubuntu 24.04" if name == "Linux" else "Microsoft Windows NT 10.0.26300.0"
            enrolled = client.post("/api/v1/agents/enroll", json={
                "token": token, "hostname": host[name], "os": operating_system, "agent_version": VERSION,
            })
            assert enrolled.status_code == 201, enrolled.text
            identity = enrolled.json()
            endpoints[name] = identity["endpoint_id"]
            headers = {"Authorization": "Bearer " + identity["agent_token"]}
            if sample is None:
                report(client, headers)
            else:
                report(client, headers, quarantine_storage=sample | {"path": "synthetic-private-file.txt"})

        past = (datetime.now(timezone.utc) - timedelta(minutes=11)).isoformat()
        with Session() as db:
            aged = db.execute(text("UPDATE endpoint_quarantine_storage SET reported_at=:past WHERE endpoint_id=:endpoint"),
                              {"endpoint": endpoints["Stale"], "past": past})
            assert aged.rowcount == 1
            db.commit()
        disabled = client.patch(f"/api/v1/endpoints/{endpoints['Disabled']}", json={"enabled": False})
        assert disabled.status_code == 200, disabled.text
        retire(client, endpoints["Unregistered"])
        del endpoints["Unregistered"]

        answer = storage()
        counts = {"all": 5, "attention": 2, "unknown": 2}
        assert answer["counts"] == counts and answer["total"] == 5
        assert [row["state"] for row in answer["items"]] == ["high", "low", "stale", "unknown", "ok"]
        by_host = {row["hostname"]: row for row in answer["items"]}
        assert set(by_host) == {host[name] for name in ("Healthy", "Quota", "Disk", "Stale", "Unknown")}
        expected = {
            "Healthy": ("ok", HEALTHY, 3 * GIB, "quota"),
            "Quota": ("low", quota_limited, GIB, "quota"),
            "Disk": ("high", disk_limited, 512 * MIB, "disk"),
            "Stale": ("stale", old_sample, 128 * MIB, "disk"),
            "Unknown": ("unknown", None, None, None),
        }
        for name, (state, sample, available, limiting_resource) in expected.items():
            row = by_host[host[name]]
            assert (row["id"], row["department"], row["agent_version"], row["state"]) == (endpoints[name], department, VERSION, state)
            if sample is None:
                assert row["storage"] is None
                continue
            measurement = row["storage"]
            assert set(measurement) == set(sample) | {"available_bytes", "limiting_resource", "reported_at"}
            assert {key: measurement[key] for key in sample} == sample
            assert (measurement["available_bytes"], measurement["limiting_resource"]) == (available, limiting_resource)
            assert measurement["reported_at"] and (name != "Stale" or measurement["reported_at"] == past)

        attention = storage(view="attention")
        assert attention["counts"] == counts and attention["total"] == 2
        assert {row["id"] for row in attention["items"]} == {endpoints["Quota"], endpoints["Disk"]}
        unknown = storage(view="unknown")
        assert unknown["counts"] == counts and unknown["total"] == 2
        assert {row["id"] for row in unknown["items"]} == {endpoints["Stale"], endpoints["Unknown"]}

        names = storage(q=host["Quota"].lower())
        assert names["counts"] == {"all": 1, "attention": 1, "unknown": 0}
        assert [row["id"] for row in names["items"]] == [endpoints["Quota"]]
        page = storage(limit=2, offset=2)
        assert page["total"] == 5 and page["counts"] == counts and page["items"] == answer["items"][2:4]
        outside = storage(limit=2, offset=5)
        assert outside["total"] == 5 and outside["items"] == []
        assert client.get(STORAGE, params={"view": "unsupported"}).status_code == 422
        assert client.get(STORAGE, params={"limit": "not a number"}).status_code == 422
    finally:
        for endpoint in endpoints.values():
            retire(client, endpoint)


def test_storage_overview_requires_read_permission(client):
    suffix = uuid4().hex[:8]
    issued = []
    try:
        with httpx.Client(base_url=client.base_url, timeout=10) as anonymous:
            assert anonymous.get(STORAGE).status_code == 401
            for permission, expected in (("read", 200), ("reports", 403)):
                made = client.post("/api/v1/api-tokens", json={"name": f"Quarantine overview {permission} {suffix}", "permissions": [permission]})
                assert made.status_code == 201, made.text
                token = made.json()
                issued.append(token["id"])
                answer = anonymous.get(STORAGE, headers={"Authorization": "Bearer " + token["token"]})
                assert answer.status_code == expected, answer.text
    finally:
        for token_id in issued:
            assert client.delete(f"/api/v1/api-tokens/{token_id}").status_code == 200
