"""Actual .NET process: isolated classification + network outage + restart + durable replay."""

import os, subprocess, threading, time, json, sqlite3
from http.server import ThreadingHTTPServer, BaseHTTPRequestHandler
from pathlib import Path
from uuid import uuid4
import httpx

root = Path(__file__).resolve().parents[2]


class Proxy(BaseHTTPRequestHandler):
    online = True
    enrollments = 0

    def log_message(self, *_):
        pass

    def do_GET(self):
        self.forward()

    def do_POST(self):
        self.forward()

    def forward(self):
        if not Proxy.online:
            self.send_response(503)
            self.end_headers()
            return
        if self.headers.get("Transfer-Encoding", "").lower() == "chunked":
            chunks = []
            while True:
                length = int(self.rfile.readline().split(b";", 1)[0], 16)
                if length == 0:
                    self.rfile.readline()
                    break
                chunks.append(self.rfile.read(length))
                self.rfile.read(2)
            data = b"".join(chunks)
        else:
            data = self.rfile.read(int(self.headers.get("Content-Length", "0")))
        headers = {
            k: v
            for k, v in self.headers.items()
            if k.lower() not in ("host", "content-length", "connection", "transfer-encoding")
        }
        try:
            r = httpx.request(
                self.command, "http://127.0.0.1:8001" + self.path, content=data, headers=headers, timeout=30
            )
            if self.path.endswith("/agents/enroll") and r.status_code == 201:
                Proxy.enrollments += 1
            self.send_response(r.status_code)
            self.send_header("Content-Type", r.headers.get("content-type", "application/json"))
            self.send_header("Content-Length", str(len(r.content)))
            self.end_headers()
            self.wfile.write(r.content)
        except httpx.HTTPError, BrokenPipeError:
            pass


proxy = ThreadingHTTPServer(("127.0.0.1", 8003), Proxy)
thread = threading.Thread(target=proxy.serve_forever, daemon=True)
thread.start()
folder = root / "data" / ("offline-" + uuid4().hex)
watch = folder / "watched"
watch.mkdir(parents=True)
department = "Offline integration " + folder.name[-8:]
with httpx.Client(base_url="http://127.0.0.1:8001", timeout=20) as c:
    c.post(
        "/api/v1/auth/login",
        json={"username": "admin", "password": (root / "data/local-admin.txt").read_text().strip()},
    ).raise_for_status()
    policy = {
        "name": "Offline classification " + uuid4().hex[:8],
        "channel": "file",
        "condition": "classifier",
        "value": "confidential_marker",
        "inspect_content": True,
        "severity": "medium",
        "department": department,
    }
    r = c.post("/api/v1/policies", json=policy)
    r.raise_for_status()
    pid = r.json()["id"]
    c.post("/api/v1/policies/" + pid + "/status", json={"status": "active"}).raise_for_status()
    token = c.post("/api/v1/enrollment-tokens", json={"department": department}).json()["token"]
    env = os.environ | {
        "DLP_SERVER_URL": "http://127.0.0.1:8003/",
        "DLP_ENROLLMENT_TOKEN": token,
        "DLP_AGENT_DATA": str(folder / "state"),
        "DLP_WATCH_DIRECTORIES": str(watch),
        "DLP_POLL_SECONDS": "5",
    }
    log = (folder / "agent.log").open("w", encoding="utf-8")

    def launch():
        return subprocess.Popen(
            [
                str(root / "data/dotnet/dotnet.exe"),
                str(root / "agent-windows/bin/Release/net10.0-windows/UniversityDlp.Agent.dll"),
            ],
            env=env,
            stdout=log,
            stderr=log,
            creationflags=subprocess.CREATE_NO_WINDOW,
        )

    process = launch()
    try:
        for _ in range(40):
            time.sleep(0.25)
            if Proxy.enrollments == 1:
                break
        else:
            raise AssertionError("Agent did not enroll")
        time.sleep(2)
        Proxy.online = False
        (watch / "synthetic-confidential.txt").write_text("конфиденциально — synthetic offline test", encoding="utf-8")
        time.sleep(3)
        with sqlite3.connect(folder / "state/queue.db") as db:
            assert db.execute("SELECT count(*) FROM events").fetchone()[0] > 0
        process.terminate()
        process.wait(timeout=10)
        process = launch()
        time.sleep(2)
        Proxy.online = True
        matched = None
        for _ in range(30):
            time.sleep(1)
            rows = c.get("/api/v1/events?channel=file&limit=500").json()["items"]
            matched = next(
                (
                    e
                    for e in rows
                    if str(watch) in e["details"].get("path", "") and any(m["id"] == pid for m in e["matches"])
                ),
                None,
            )
            if matched:
                break
        assert matched, "No classified file event delivered after reconnect/restart"
        assert "text" not in matched["details"] and any(
            x["id"] == "confidential_marker" for x in matched["details"]["classifications"]
        )
        assert Proxy.enrollments == 1, "Restart enrolled a second identity"
        for _ in range(15):
            with sqlite3.connect(folder / "state/queue.db") as db:
                remaining = db.execute("SELECT count(*) FROM events").fetchone()[0]
            if remaining == 0:
                break
            time.sleep(1)
        assert remaining == 0, "Acknowledged queue did not drain"
        report = {
            "passed": True,
            "actual_dotnet_process": True,
            "isolated_content_classification": True,
            "no_raw_text_transmitted": True,
            "network_outage_buffered": True,
            "process_restart_persisted": True,
            "single_enrollment": True,
            "queue_drained": True,
        }
        (root / "data/offline-report.json").write_text(json.dumps(report, indent=2), encoding="utf-8")
        print(
            "PASS: actual .NET classification, no raw text, offline queue, restart, identity persistence, reconnect and ACK drain"
        )
    finally:
        process.terminate()
        process.wait(timeout=10)
        log.close()
        proxy.shutdown()
        proxy.server_close()
