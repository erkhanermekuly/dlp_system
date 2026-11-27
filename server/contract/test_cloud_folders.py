"""Folders of cloud storage (OneDrive, Google Drive, Dropbox, Yandex Disk) as a place of a file policy: the agent marks
what is written into a folder a client synchronises, and a rule with the location «cloud» decides those files alone —
registering them, or having the agent take them into quarantine like a file on a removable medium."""

from uuid import uuid4

from app.database import now
from test_removable_block import block_policy, publish, published, stored
from test_system import client, make_agent, make_policy  # noqa: F401


def written(event_type, status="audit", **more):
    details = {"path": "C:\\Users\\student\\OneDrive\\список группы.xlsx", "size": 4096, "inspection_status": "inspected", "classifications": [{"id": "kz_iin", "count": 2}],
               "local_rule_matches": [], "rule_errors": [], "cloud_sync": True, "cloud_provider": "onedrive", "enforcement_status": status} | more
    return {"event_id": str(uuid4()), "event_type": event_type, "occurred_at": now(), "username": "KAZTBU\\student", "details": details}


def test_a_rule_for_cloud_folders_decides_the_files_written_there_and_nothing_else(client):
    department = "Облако " + uuid4().hex[:6]
    identity, headers, _ = make_agent(client, department=department)
    assert client.post("/api/v1/agents/heartbeat", headers=headers, json={"username": "KAZTBU\\student", "capabilities": ["file.audit", "file.quarantine", "file.quarantine.release", "file.cloud"]}).status_code == 200
    assert "file.cloud" in client.get("/api/v1/endpoints/" + identity["endpoint_id"]).json()["capabilities"]
    rule = published(client, name="ИИН в облачных папках " + uuid4().hex[:6], location="cloud", department=department)
    watching = make_policy(client, name="Запись в облако: учёт " + uuid4().hex[:6], channel="file", condition="any", value="", location="cloud", mode="alert",
                           department=department)
    assert publish(client, watching).status_code == 200
    try:
        mine = {p["id"]: p for p in client.get("/api/v1/agents/policy", headers=headers).json()["policies"]}
        assert mine[rule["id"]]["location"] == "cloud" and mine[rule["id"]]["mode"] == "block"
        # The agent confirms the blocking rule as carried out by its quarantine.
        r = client.post("/api/v1/agents/heartbeat", headers=headers, json={"username": "KAZTBU\\student", "capabilities": ["file.audit", "file.quarantine", "file.cloud"],
                                                                         "policy_state": {rule["id"]: {"version": rule["version"], "status": "quarantine"},
                                                                                          watching["id"]: {"version": watching["version"], "status": "audit"}}})
        assert r.status_code == 200, r.text
        assert client.get("/api/v1/endpoints/" + identity["endpoint_id"]).json()["status"] == "active"

        kept = uuid4().hex
        taken = written("file.inspected", "quarantined", enforcement_mechanism="agent.cloud.quarantine", quarantine_id=kept, sha256=uuid4().hex + uuid4().hex,
                        blocked_by=[{"policy_id": rule["id"], "version": rule["version"]}])
        noted = written("file.cloud_write", inspection_status="not_inspected", classifications=[])
        # The same file in an ordinary folder, and on a removable medium: none of a cloud rule's business.
        folder = written("file.inspected", "quarantined", cloud_sync=False, quarantine_id=uuid4().hex)
        medium = written("file.inspected", removable=True, serial="CF-" + uuid4().hex[:6], cloud_sync=False)
        assert client.post("/api/v1/agents/events:batch", headers=headers, json={"events": [taken, noted, folder, medium]}).status_code == 200

        row = stored(client, identity, taken["event_id"])
        assert row["outcome"] == "blocked" and row["enforcement_status"] == "blocked", row
        assert {match["id"] for match in row["matches"]} == {rule["id"], watching["id"]}
        assert [match["id"] for match in stored(client, identity, noted["event_id"])["matches"]] == [watching["id"]]
        claimed = stored(client, identity, folder["event_id"])
        assert claimed["matches"] == [] and claimed["outcome"] == "unverified", claimed
        assert stored(client, identity, medium["event_id"])["matches"] == []
        assert [i for i in client.get("/api/v1/incidents").json() if i["policy_id"] == rule["id"] and i["endpoint_id"] == identity["endpoint_id"]]

        # The file is in the quarantine of the officer like one taken off a medium, named by the client of the storage
        # instead of a medium, and may be given back.
        items = {i["id"]: i for i in client.get("/api/v1/quarantine", params={"endpoint_id": identity["endpoint_id"]}).json()["items"]}
        item = items[kept]
        assert item["path"].endswith("список группы.xlsx") and item["serial"] == "" and rule["name"] in item["policies"]
        assert item["cloud_provider"] == "onedrive", item
        assert items[folder["details"]["quarantine_id"]]["cloud_provider"] == ""
    finally:
        for policy in (rule, watching):
            client.post("/api/v1/policies/" + policy["id"] + "/status", json={"status": "paused"})


def test_what_may_be_published_for_cloud_folders(client):
    # The place is one of the file channel only.
    r = client.post("/api/v1/policies", json={"name": "Облако не для браузера " + uuid4().hex[:6], "channel": "web", "condition": "any", "mode": "audit", "location": "cloud"})
    assert r.status_code == 422 and "облачного диска" in r.json()["detail"][0]["msg"], r.text
    # A block of files needs a place where the agent can take the file away: a medium or a cloud folder.
    r = publish(client, block_policy(client, location="any"))
    assert r.status_code == 422 and "облачных дисков" in r.json()["detail"], r.text
    # By content, without the permission to read content.
    r = publish(client, block_policy(client, location="cloud", condition="keyword", value="секретно", inspect_content=False))
    assert r.status_code == 422 and "содержим" in r.json()["detail"], r.text
