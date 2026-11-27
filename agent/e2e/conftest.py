"""End-to-end checks of the Rust agent: the real `dlp-agent.exe` of the package (agent\\dist) against a real
dlp-server process with a throwaway database, as the contract tests of the server start it.

    agent\\package.ps1
    cd agent\\e2e; ..\\..\\.venv\\Scripts\\python.exe -m pytest -q

The agent runs as a plain process of the person who runs the tests (not as a service): its data are in a temp
folder, a folder stands in for a removable medium (DLP_LAB_REMOVABLE_ROOTS), nothing of the computer is changed.
What needs the installed services (the watchdog, the refusal to stop, the installer) is checked by
agent\\acceptance\\run-elevated.ps1.
"""

import os
import shutil
import socket
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "server" / "contract"))

import harness  # noqa: E402

harness.configure_environment()


def _encrypted_address():
    """Gives the server of this run a second, encrypted address with the certificate authority of an installation
    («dlp-server tls-init»), so that the agent can be checked over HTTPS with mutual TLS."""
    binary = harness._build()
    folder = harness.WORK / "tls"
    subprocess.run([binary, "tls-init", str(folder), "127.0.0.1", "localhost"], check=True, capture_output=True)
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        port = probe.getsockname()[1]
    os.environ["DLP_TLS_CERT_FILE"] = str(folder / "server.pem")
    os.environ["DLP_TLS_KEY_FILE"] = str(folder / "server.key")
    os.environ["DLP_TLS_LISTEN"] = f"127.0.0.1:{port}"
    return {"url": f"https://127.0.0.1:{port}", "ca": str(folder / "ca.pem")}


try:
    TLS = _encrypted_address()
except (OSError, subprocess.CalledProcessError):
    TLS = None
harness.start()

import pytest  # noqa: E402

DIST = Path(os.getenv("DLP_AGENT_DIST", ROOT / "agent" / "dist"))
AGENT = DIST / "dlp-agent.exe"
DEPARTMENT = "Бухгалтерия"


def wait_for(probe, timeout=60, pause=0.5, what="the expected state"):
    """Repeats `probe` until it returns something true; fails with what was being waited for."""
    deadline = time.monotonic() + timeout
    while True:
        found = probe()
        if found:
            return found
        if time.monotonic() > deadline:
            raise AssertionError(f"timed out after {timeout}s waiting for {what}")
        time.sleep(pause)


def free_port():
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        return probe.getsockname()[1]


class Console:
    """The console of the officer: one signed-in session of the administrator."""

    def __init__(self):
        self.http = harness.TestClient()
        self.http.__enter__()
        self.published = []
        harness.hook("reset-rate-limits")
        reply = self.http.post("/api/v1/auth/login", json={"username": "admin", "password": os.environ["DLP_ADMIN_PASSWORD"]})
        assert reply.status_code == 200, reply.text

    def close(self):
        self.http.__exit__(None, None, None)

    def token(self, department=DEPARTMENT, **more):
        reply = self.http.post("/api/v1/enrollment-tokens", json={"department": department} | more)
        assert reply.status_code == 200, reply.text
        return reply.json()["token"]

    def policy(self, publish=True, **fields):
        body = {"name": "E2E " + os.urandom(3).hex(), "channel": "file", "condition": "classifier", "value": "kz_iin", "mode": "alert",
                "department": DEPARTMENT, "inspect_content": True} | fields
        reply = self.http.post("/api/v1/policies", json=body)
        assert reply.status_code == 201, reply.text
        policy = reply.json()
        if publish:
            if body["mode"] == "block" or body.get("severity") == "critical":
                reviewed = self.http.post(f"/api/v1/policies/{policy['id']}/review", json={"version": policy["version"], "comment": "Проверено в сквозной проверке"})
                assert reviewed.status_code in (200, 201), reviewed.text
            active = self.http.post(f"/api/v1/policies/{policy['id']}/status", json={"status": "active"})
            assert active.status_code == 200, active.text
            self.published.append(policy)
        return policy

    def retire_all(self):
        """Withdraws what a scenario published, also when it failed half-way: the next scenario starts clean."""
        while self.published:
            self.retire(self.published.pop())

    def retire(self, policy):
        self.http.post(f"/api/v1/policies/{policy['id']}/status", json={"status": "archived"})

    def endpoint(self, hostname_or_id):
        for endpoint in self.http.get("/api/v1/endpoints").json():
            if hostname_or_id in (endpoint["id"], endpoint["hostname"]):
                return endpoint
        return None

    def events(self, endpoint_id, event_type=None):
        items = self.http.get("/api/v1/events?endpoint_id=" + endpoint_id).json()["items"]
        return [item for item in items if event_type is None or item["event_type"] == event_type]

    def incidents(self, endpoint_id):
        return [incident for incident in self.http.get("/api/v1/incidents").json() if incident["endpoint_id"] == endpoint_id]


class Agent:
    """One agent process with its own data folder, watched folder and a folder that stands in for a flash drive."""

    def __init__(self, console, base, **environment):
        self.console = console
        self.base = Path(base)
        self.data = self.base / "data"
        self.documents = self.base / "documents"
        self.stick = self.base / "stick"
        self.cloud = self.base / "cloud"
        for folder in (self.data, self.documents, self.stick, self.cloud):
            folder.mkdir(parents=True, exist_ok=True)
        self.serial = "E2E-" + os.urandom(4).hex().upper()
        self.gate_port = free_port()
        self.hostname = "E2E-" + os.urandom(3).hex().upper()
        self.environment = {
            "DLP_SERVER_URL": harness.start(),
            "DLP_AGENT_DATA": str(self.data),
            "DLP_POLL_SECONDS": "5",
            "DLP_WATCH_DIRECTORIES": str(self.documents),
            "DLP_LAB_REMOVABLE_ROOTS": f"{self.stick}={self.serial}",
            "DLP_MEDIA_REQUEST": "auto",
            # A folder stands in for the folder of a cloud client. The folders of the person who runs the checks (their
            # OneDrive, their Dropbox) are never looked for: a rule of a scenario must not reach their files.
            "DLP_CLOUD_FOLDERS": f"{self.cloud}=onedrive",
            "DLP_CLOUD_DISCOVERY": "off",
            "DLP_BROWSER_PORT": str(self.gate_port),
            "DLP_AGENT_KEY_STORAGE": "software",
            "DLP_NOTICE_LANGUAGE": "ru",
            "DLP_REMOVABLE_SCAN_SECONDS": "2",
            # The clipboard of the person who runs the checks is theirs: the watch over it stays off here.
            "DLP_CLIPBOARD_GUARD": "off",
            # What a group policy of this computer sets for the agent installed on it is not this stand's: the
            # agent reads a setting from the registry only when its environment does not name it.
            "DLP_USB_ENFORCEMENT_ENABLED": "false",
            "DLP_USER_NOTICES_ENABLED": "false",
            "COMPUTERNAME": self.hostname,
        } | environment
        self.process = None
        self.log = None

    def _environment(self, extra=None):
        environment = {name: value for name, value in os.environ.items() if not name.startswith("DLP_")}
        return environment | self.environment | (extra or {})

    def start(self, token=None):
        assert self.process is None or self.process.poll() is not None, "the agent is running already"
        extra = {"DLP_ENROLLMENT_TOKEN": token} if token else {}
        self.log = open(self.base / "agent-output.log", "ab")
        self.process = subprocess.Popen([str(AGENT)], env=self._environment(extra), stdout=self.log, stderr=subprocess.STDOUT,
                                        creationflags=subprocess.CREATE_NEW_PROCESS_GROUP)
        return self

    def enroll(self):
        self.start(self.console.token())
        self.endpoint_id = wait_for(lambda: (self.console.endpoint(self.hostname) or {}).get("id"), what="the agent in the registry of devices")
        return self

    def run(self, *arguments, timeout=60):
        """Runs the agent program in one of its command-line modes with the settings of this agent."""
        return subprocess.run([str(AGENT), *arguments], env=self._environment(), capture_output=True, timeout=timeout)

    def alive(self):
        return self.process is not None and self.process.poll() is None

    def stop(self):
        if self.process and self.process.poll() is None:
            self.process.terminate()
            try:
                self.process.wait(15)
            except subprocess.TimeoutExpired:
                self.process.kill()
        if self.log:
            self.log.close()
            self.log = None

    def output(self, tail=4000):
        try:
            journal = (self.data / "agent.log").read_text(encoding="utf-8", errors="replace")[-tail:]
        except OSError:
            journal = ""
        try:
            printed = (self.base / "agent-output.log").read_text(encoding="utf-8", errors="replace")[-tail:]
        except OSError:
            printed = ""
        return f"--- agent.log ---\n{journal}\n--- output ---\n{printed}"

    def events(self, event_type=None):
        return self.console.events(self.endpoint_id, event_type)

    def wait_event(self, event_type, where=lambda event: True, timeout=60):
        try:
            return wait_for(lambda: next((e for e in self.events(event_type) if where(e)), None), timeout, what=f"an event {event_type}")
        except AssertionError as problem:
            seen = [(e["event_type"], e["details"].get("path", ""), e["details"].get("enforcement_status", ""), e["details"].get("reason", "")) for e in self.events()]
            raise AssertionError(f"{problem}\nevents of the agent on the server: {seen}\n{self.output()}") from None


@pytest.fixture(scope="session")
def console():
    if not AGENT.exists():
        pytest.exit(f"No agent package in {DIST}: run agent\\package.ps1 first", returncode=2)
    session = Console()
    yield session
    session.close()


@pytest.fixture()
def agent_factory(console):
    made = []
    base = Path(tempfile.mkdtemp(prefix="dlp-agent-e2e-"))

    def make(**environment):
        agent = Agent(console, base / f"agent-{len(made)}", **environment)
        made.append(agent)
        return agent

    yield make
    for agent in made:
        agent.stop()
    console.retire_all()
    shutil.rmtree(base, ignore_errors=True)


@pytest.fixture()
def agent(agent_factory):
    return agent_factory().enroll()
