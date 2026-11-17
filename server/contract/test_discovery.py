"""Search for protected data at rest (ТЗ 2.1, DS-01 … DS-03): tasks, runs of the agents and the report.

The agent itself (scan at low priority, pause while the person works, owner and readers of a file, index of files
already read) is checked by its self-test; here the server: who gets which task, what a run records, what the report
shows and that a complete run replaces the findings of the previous one.
"""

from uuid import uuid4

from test_removable_block import published
from test_system import client, make_agent  # noqa: F401


def finding(path, classifications, open_to_all=False):
    return {"path": path, "size": 2048, "modified_at": "2026-11-01T10:00:00Z", "owner": "KAZTBU\\ivanov", "readers": ["KAZTBU\\ivanov", "BUILTIN\\Users"] if open_to_all else ["KAZTBU\\ivanov"],
            "open_to_all": open_to_all, "format": "docx", "classifications": classifications, "key_containers": []}


def test_tasks_runs_and_the_report(client):
    department = "Кафедра " + uuid4().hex[:6]
    identity, headers, _ = make_agent(client, department=department)
    _, elsewhere, _ = make_agent(client, department="Другой отдел " + uuid4().hex[:4])

    r = client.post("/api/v1/discovery/tasks", json={"name": "Диски кафедры", "scope": {"department": department}, "paths": ["fixed_drives", "relative\\path"]})
    assert r.status_code == 422, r.text
    r = client.post("/api/v1/discovery/tasks", json={"name": "Диски кафедры", "scope": {"department": department}, "paths": ["fixed_drives", "\\\\fs01\\Общая"],
                                                     "schedule": "weekly", "weekday": 6, "hour": 13, "idle_minutes": 5})
    assert r.status_code == 201, r.text
    task = r.json()
    listed = next(t for t in client.get("/api/v1/discovery/tasks").json() if t["id"] == task["id"])
    assert listed["computers"] == 1, listed

    # Only the computers of its scope get the task, with the policies.
    mine = client.get("/api/v1/agents/policy", headers=headers).json()["discovery"]
    assert [t["id"] for t in mine] == [task["id"]] and mine[0]["paths"] == ["fixed_drives", "\\\\fs01\\Общая"] and mine[0]["idle_minutes"] == 5
    assert task["id"] not in [t["id"] for t in client.get("/api/v1/agents/policy", headers=elsewhere).json()["discovery"]]
    assert client.post("/api/v1/agents/discovery/runs", headers=elsewhere, json={"task_id": task["id"]}).status_code == 409

    # «Run now» reaches the agent.
    assert client.post(f"/api/v1/discovery/tasks/{task['id']}/run-now").status_code == 200
    assert client.get("/api/v1/agents/policy", headers=headers).json()["discovery"][0]["run_now_at"]

    # A rule of the computer is shown next to what it would catch, wherever the rule applies.
    rule = published(client, department=department)
    run = client.post("/api/v1/agents/discovery/runs", headers=headers, json={"task_id": task["id"]})
    assert run.status_code == 201, run.text
    run_id = run.json()["run_id"]
    r = client.post(f"/api/v1/agents/discovery/runs/{run_id}/findings", headers=headers, json={"findings": [
        finding("C:\\Users\\ivanov\\Documents\\список.docx", [{"id": "kz_iin", "count": 40}], open_to_all=True),
        finding("D:\\Архив\\карты.xlsx", [{"id": "payment_card", "count": 3}]),
        finding("C:\\Users\\ivanov\\пусто.txt", []),
    ]})
    assert r.status_code == 200 and r.json()["files_found"] == 2, r.text
    r = client.post(f"/api/v1/agents/discovery/runs/{run_id}/finish", headers=headers, json={"state": "done", "files_scanned": 1200, "bytes_scanned": 10**9, "paused_seconds": 600})
    assert r.status_code == 200, r.text
    assert client.post(f"/api/v1/agents/discovery/runs/{run_id}/findings", headers=headers, json={"findings": []}).status_code == 409

    report = client.get(f"/api/v1/discovery/findings?task_id={task['id']}").json()
    assert report["total"] == 2
    iin = next(f for f in report["items"] if f["path"].endswith("список.docx"))
    assert iin["owner"] == "KAZTBU\\ivanov" and iin["open_to_all"] is True and iin["hostname"] == identity.get("hostname", iin["hostname"])
    assert rule["id"] in [p["id"] for p in iin["policies"]], iin
    assert client.get(f"/api/v1/discovery/findings?task_id={task['id']}&open=1").json()["total"] == 1
    assert client.get(f"/api/v1/discovery/findings?task_id={task['id']}&classifier=payment_card").json()["total"] == 1
    assert client.get(f"/api/v1/discovery/findings?task_id={task['id']}&q=архив").json()["total"] == 1
    csv = client.get(f"/api/v1/discovery/findings.csv?task_id={task['id']}")
    assert csv.status_code == 200 and "список.docx" in csv.text and "Кто может читать" in csv.text
    runs = client.get(f"/api/v1/discovery/runs?task_id={task['id']}").json()
    assert runs[0]["state"] == "done" and runs[0]["files_scanned"] == 1200 and runs[0]["paused_seconds"] == 600

    # The next complete run replaces what the previous one found: the card file was removed meanwhile.
    run_id = client.post("/api/v1/agents/discovery/runs", headers=headers, json={"task_id": task["id"]}).json()["run_id"]
    client.post(f"/api/v1/agents/discovery/runs/{run_id}/findings", headers=headers, json={"findings": [finding("C:\\Users\\ivanov\\Documents\\список.docx", [{"id": "kz_iin", "count": 40}])]})
    client.post(f"/api/v1/agents/discovery/runs/{run_id}/finish", headers=headers, json={"state": "done", "files_scanned": 1100})
    assert [f["path"] for f in client.get(f"/api/v1/discovery/findings?task_id={task['id']}").json()["items"]] == ["C:\\Users\\ivanov\\Documents\\список.docx"]

    # A paused task is taken away from the agent, and a run cannot start.
    assert client.patch(f"/api/v1/discovery/tasks/{task['id']}", json={"status": "paused"}).status_code == 200
    assert client.get("/api/v1/agents/policy", headers=headers).json()["discovery"] == []
    assert client.post("/api/v1/agents/discovery/runs", headers=headers, json={"task_id": task["id"]}).status_code == 409
    client.patch(f"/api/v1/discovery/tasks/{task['id']}", json={"status": "archived"})
    client.post("/api/v1/policies/" + rule["id"] + "/status", json={"status": "archived"})
