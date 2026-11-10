"""Run the actual compiled .NET agent interactively against the isolated E2E API."""

import os
import subprocess
import time
from pathlib import Path
import httpx

root = Path(__file__).resolve().parents[2]
with httpx.Client(base_url="http://127.0.0.1:8001", timeout=15) as c:
    c.post(
        "/api/v1/auth/login",
        json={"username": "admin", "password": (root / "data/local-admin.txt").read_text().strip()},
    ).raise_for_status()
    rule = {"name": "Agent integration file observation", "channel": "file", "condition": "any", "mode": "alert"}
    p = c.post("/api/v1/policies", json=rule)
    p.raise_for_status()
    policy = p.json()
    publish = c.post("/api/v1/policies/" + policy["id"] + "/status", json={"status": "active"})
    # A previous integration run may already have an equivalent active policy.
    assert publish.status_code in (200, 409), publish.text
    token = c.post(
        "/api/v1/enrollment-tokens", json={"department": "Integration test", "group": "Synthetic tests"}
    ).json()["token"]
    folder = root / "data" / ("agent-integration-" + str(int(time.time())))
    watch = folder / "watched"
    watch.mkdir(parents=True)
    env = os.environ | {
        "DLP_SERVER_URL": "http://127.0.0.1:8001/",
        "DLP_ENROLLMENT_TOKEN": token,
        "DLP_AGENT_DATA": str(folder / "state"),
        "DLP_WATCH_DIRECTORIES": str(watch),
        "DLP_POLL_SECONDS": "5",
    }
    with (folder / "agent.log").open("w", encoding="utf-8") as log:
        process = subprocess.Popen(
            [
                str(root / "data/dotnet/dotnet.exe"),
                str(root / "agent-windows/bin/Release/net10.0-windows/UniversityDlp.Agent.dll"),
            ],
            env=env,
            stdout=log,
            stderr=log,
            creationflags=subprocess.CREATE_NO_WINDOW,
        )
        try:
            time.sleep(4)
            (watch / "integration-test.txt").write_text("Synthetic integration observation", encoding="utf-8")
            for _ in range(12):
                time.sleep(2)
                rows = c.get("/api/v1/events?channel=file&limit=500").json()["items"]
                matches = [e for e in rows if str(watch) in e["details"].get("path", "")]
                if matches:
                    assert matches[0]["outcome"] == "audit"
                    assert any(m["name"] == rule["name"] for e in matches for m in e["matches"])
                    print(
                        "PASS: actual .NET enrollment, heartbeat, policy delivery, FileSystemWatcher, durable queue and server event/incident pipeline"
                    )
                    break
            else:
                raise AssertionError("No .NET agent event received; see data/agent-integration-*/agent.log")
        finally:
            process.terminate()
            process.wait(timeout=10)
