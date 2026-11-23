"""Contract tests talk to a real dlp-server process over HTTP.

The scenarios were written for release 0.5.0 and describe the behaviour of the API, not of a programming
language: the Go server has to pass them unchanged. This module builds the server, starts it on a free
port with a throwaway database and gives the tests the few handles they need:

    TestClient      an HTTP client with its own cookie jar (one browser session)
    hook(name, ...) test-only switches of the server (DLP_TEST_HOOKS): rate limits, MFA mode, environment

The tests also read and prepare rows directly in the database (see app/database.py in this folder);
that is the same database file the server works with.
"""

import atexit
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import time
from pathlib import Path

import httpx

ROOT = Path(__file__).resolve().parents[2]
SERVER = ROOT / "server"
WORK = Path(tempfile.mkdtemp(prefix="university-dlp-contract-"))

_process = None
_url = ""
_binary = ""


def configure_environment():
    """Throwaway database, keys and administrator password. Called once, before anything imports app.database."""
    os.environ["DATABASE_URL"] = os.getenv("DLP_TEST_DATABASE_URL", "sqlite:///" + (WORK / "test.db").as_posix())
    os.environ["DLP_ADMIN_PASSWORD"] = "Test-Password-Only-123!"
    os.environ["DLP_KEY_FILE"] = str(WORK / "mfa.key")
    os.environ["REQUIRE_MFA"] = "false"
    os.environ["DLP_AUDIT_KEY_FILE"] = str(WORK / "audit.key")
    os.environ["DLP_EVIDENCE_KEY_FILE"] = str(WORK / "evidence.key")


def _build():
    binary = os.getenv("DLP_SERVER_BINARY")
    if binary:
        return binary
    go = ROOT / "data" / "go" / "bin" / ("go.exe" if os.name == "nt" else "go")
    target = WORK / ("dlp-server.exe" if os.name == "nt" else "dlp-server")
    if os.name == "nt":  # OneDrive cloud files break the Go build: see server/materialize.ps1
        subprocess.run(["powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", str(SERVER / "materialize.ps1")], check=False)
    env = dict(os.environ, GOFLAGS="-mod=mod", CGO_ENABLED="0", GOTOOLCHAIN="local")
    if go.exists():
        env.update(GOROOT=str(go.parents[1]), GOPATH=str(ROOT / "data" / "gopath"), GOCACHE=str(ROOT / "data" / "gocache"))
    command = [str(go) if go.exists() else "go", "build", "-o", str(target)]
    if os.getenv("DLP_BUILD_TAGS"):
        command += ["-tags", os.environ["DLP_BUILD_TAGS"]]  # leave out modules that do not compile yet, e.g. "no_reports"
    subprocess.run(command + ["./cmd/dlp-server"], cwd=SERVER, env=env, check=True)
    return str(target)


def start():
    """Start the server once per test run and return its address."""
    global _process, _url, _binary
    if _process and _process.poll() is None:
        return _url
    binary = _binary = _build()
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        port = probe.getsockname()[1]
    env = dict(
        os.environ,
        DLP_LISTEN=f"127.0.0.1:{port}",
        DLP_TEST_HOOKS="true",
        # The scenarios create the policies they need; the ready-made set is tested by its own scenario.
        DLP_DEFAULT_POLICIES="off",
        # The scenarios start the background monitor themselves where they need it.
        DLP_MONITOR_ENABLED=os.environ.get("DLP_MONITOR_ENABLED", "true"),
    )
    log = open(WORK / "server.log", "wb")
    _process = subprocess.Popen([binary], cwd=WORK, env=env, stdout=log, stderr=subprocess.STDOUT)
    _url = f"http://127.0.0.1:{port}"
    deadline = time.monotonic() + 60
    while time.monotonic() < deadline:
        if _process.poll() is not None:
            break
        try:
            if httpx.get(_url + "/api/v1/health", timeout=2).status_code == 200:
                return _url
        except httpx.HTTPError:
            time.sleep(0.1)
    log.close()
    raise RuntimeError("dlp-server did not start:\n" + (WORK / "server.log").read_text(encoding="utf-8", errors="replace")[-4000:])


def stop():
    global _process
    if _process and _process.poll() is None:
        _process.terminate()
        try:
            _process.wait(10)
        except subprocess.TimeoutExpired:
            _process.kill()
    _process = None
    if not os.getenv("DLP_KEEP_CONTRACT_DATA"):
        shutil.rmtree(WORK, ignore_errors=True)


atexit.register(stop)


def binary():
    """The dlp-server program the run is testing, for a scenario that needs a server process of its own."""
    start()
    return _binary


def server_log(tail=3000):
    try:
        return (WORK / "server.log").read_text(encoding="utf-8", errors="replace")[-tail:]
    except OSError:
        return ""


def hook(name, payload=None, missing_ok=False):
    """Call a test-only switch of the server and return its JSON answer."""
    response = httpx.post(start() + "/api/v1/_test/" + name, json=payload or {}, timeout=60)
    if response.status_code == 404 and missing_ok:
        return None
    assert response.status_code == 200, f"test hook {name}: {response.status_code} {response.text}"
    return response.json()


class TestClient(httpx.Client):
    """One console or agent session. Entering it stands for the start of the application, as it did in release 0.5.0."""

    __test__ = False

    def __init__(self, app=None, **options):
        options.setdefault("timeout", 120)
        super().__init__(base_url=start(), follow_redirects=True, **options)

    def __enter__(self):
        hook("lifespan-start", missing_ok=True)
        return super().__enter__()

    def __exit__(self, *exc):
        try:
            return super().__exit__(*exc)
        finally:
            hook("lifespan-stop", missing_ok=True)


class _RateWindows:
    def clear(self):
        hook("reset-rate-limits")


rate_windows = _RateWindows()
