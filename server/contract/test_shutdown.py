"""A stopping server finishes what it was doing: on SIGTERM (systemctl stop; Ctrl+Break on Windows) it stops taking
connections, answers the requests in progress and sends the letters still queued in memory before the process ends.
The scenario runs a server process of its own, with its own database, so the shared one is not stopped."""

import os
import shutil
import signal
import socket
import socketserver
import subprocess
import tempfile
import threading
import time
from pathlib import Path
from uuid import uuid4

import httpx

import harness
from test_registry import department, publish, send
from test_system import make_agent


class SlowMailServer(socketserver.StreamRequestHandler):
    """An SMTP server that takes its time before it accepts the text of a letter, as a busy one does."""

    def handle(self):
        self.wfile.write(b"220 slow ESMTP\r\n")
        body = None
        for line in self.rfile:
            if body is not None:
                if line == b".\r\n":
                    self.server.messages.append(b"".join(body))
                    body = None
                    self.wfile.write(b"250 stored\r\n")
                else:
                    body.append(line)
            elif line[:4].upper() == b"DATA":
                time.sleep(self.server.delay)  # a sender that is gone by now never sends the text
                body = []
                self.wfile.write(b"354 go ahead\r\n")
            elif line[:4].upper() == b"QUIT":
                self.wfile.write(b"221 bye\r\n")
                break
            else:
                self.wfile.write(b"250 ok\r\n")


def free_port():
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        return probe.getsockname()[1]


def test_a_stopping_server_answers_its_requests_and_sends_its_letters():
    mail = socketserver.ThreadingTCPServer(("127.0.0.1", 0), SlowMailServer)
    mail.messages, mail.delay, mail.daemon_threads = [], 3, True
    threading.Thread(target=mail.serve_forever, daemon=True).start()
    work = Path(tempfile.mkdtemp(prefix="university-dlp-shutdown-"))
    port = free_port()
    env = dict(
        os.environ,
        DATABASE_URL="sqlite:///" + (work / "shutdown.db").as_posix(),
        DLP_KEY_FILE=str(work / "mfa.key"),
        DLP_AUDIT_KEY_FILE=str(work / "audit.key"),
        DLP_EVIDENCE_KEY_FILE=str(work / "evidence.key"),
        DLP_LISTEN=f"127.0.0.1:{port}",
        DLP_DEFAULT_POLICIES="off",
        DLP_MONITOR_ENABLED="false",
        DLP_TEST_HOOKS="false",  # the periodic work of the modules runs as in an installation
        DLP_SMTP_HOST="127.0.0.1",
        DLP_SMTP_PORT=str(mail.server_address[1]),
        DLP_SMTP_FROM="dlp@university.example",
        DLP_SMTP_TO="soc@university.example",
        DLP_SMTP_STARTTLS="false",
        DLP_SMTP_MIN_SEVERITY="high",
    )
    windows = os.name == "nt"
    log = open(work / "server.log", "wb")
    # A process group of its own: Ctrl+Break reaches this server only, not the test run.
    process = subprocess.Popen([harness.binary()], cwd=work, env=env, stdout=log, stderr=subprocess.STDOUT,
                               creationflags=subprocess.CREATE_NEW_PROCESS_GROUP if windows else 0)
    base = f"http://127.0.0.1:{port}"
    try:
        deadline = time.monotonic() + 60
        while True:
            assert process.poll() is None and time.monotonic() < deadline, "the server did not start"
            try:
                if httpx.get(base + "/api/v1/health", timeout=2).status_code == 200:
                    break
            except httpx.HTTPError:
                time.sleep(0.1)
        with httpx.Client(base_url=base, timeout=60) as c:
            assert c.post("/api/v1/auth/login", json={"username": "admin", "password": os.environ["DLP_ADMIN_PASSWORD"]}).status_code == 200
            dept = department()
            _, headers, _ = make_agent(c, dept)
            publish(c, channel="usb", condition="any", department=dept, severity="high")
            # A new incident: its warning is queued in memory, and the mail server holds it for some seconds.
            send(c, headers, "usb.volume_connected", {"serial": "SHUTDOWN-" + uuid4().hex})

        # A request in progress when the signal comes: the rest of its body arrives afterwards.
        answer = {}

        def body():
            yield b'{"username": "shutdown-' + uuid4().hex[:6].encode() + b'", '
            time.sleep(2)
            yield b'"password": "Not-The-Password-000!"}'

        def slow_request():
            try:
                answer["status"] = httpx.post(base + "/api/v1/auth/login", content=body(), headers={"Content-Type": "application/json"},
                                              timeout=30).status_code
            except httpx.HTTPError as problem:
                answer["error"] = repr(problem)

        request = threading.Thread(target=slow_request)
        request.start()
        time.sleep(0.7)
        process.send_signal(signal.CTRL_BREAK_EVENT if windows else signal.SIGTERM)
        assert process.wait(40) == 0
        request.join(30)
        assert answer.get("status") == 401, answer  # answered, not cut off
        assert len(mail.messages) == 1 and dept.encode() in mail.messages[0], mail.messages
        log.flush()
        assert b"at exit" not in (work / "server.log").read_bytes()  # no wait of the shutdown ran out
    finally:
        if process.poll() is None:
            process.kill()
            process.wait(10)
        log.close()
        mail.shutdown()
        mail.server_close()
        shutil.rmtree(work, ignore_errors=True)
