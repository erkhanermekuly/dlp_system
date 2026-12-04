"""The Windows launcher must prepare a rebuild before stopping its existing server."""

import os
import shutil
import socket
import subprocess
import time
from pathlib import Path

import httpx
import pytest

import harness

pytestmark = pytest.mark.skipif(os.name != "nt", reason="Windows PowerShell launcher")


@pytest.mark.parametrize("fault", ["compiler", "console-asset"])
def test_failed_preparation_keeps_previous_local_server(tmp_path, fault):
    for folder in ("data/bin", "data/go/bin", "server", "frontend/dist", "data/console"):
        (tmp_path / folder).mkdir(parents=True)
    for script in ("start.ps1", "stop.ps1"):
        shutil.copyfile(harness.ROOT / script, tmp_path / script)
    (tmp_path / "server/materialize.ps1").write_text("Write-Output Fixture-Rebuild", encoding="ascii")
    for folder in ("frontend/dist", "data/console"):
        (tmp_path / folder / "index.html").write_text("fixture console", encoding="ascii")
    (tmp_path / "data/local-mfa.txt").write_text("off", encoding="ascii")

    binary = tmp_path / "data/bin/dlp-server.exe"
    shutil.copyfile(harness.binary(), binary)
    windows = Path(os.environ["SystemRoot"])
    if fault == "compiler":
        shutil.copyfile(windows / "System32/where.exe", tmp_path / "data/go/bin/go.exe")
        failure = b"Fixture-Rebuild"
    else:
        (tmp_path / "frontend/dist/index.html").write_text('<script src="/assets/missing-fixture.js"></script>', encoding="ascii")
        failure = b"missing-fixture.js"
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        port = probe.getsockname()[1]
    env = {key: value for key, value in os.environ.items() if not key.startswith("DLP_")}
    env.update(
        DATABASE_URL="sqlite:///" + (tmp_path / "data/local.db").as_posix(),
        DLP_LISTEN=f"127.0.0.1:{port}",
        DLP_ADMIN_PASSWORD="Fixture-Only-Restart-145!",
        DLP_MFA="off",
        DLP_MONITOR_ENABLED="false",
        PATH=os.pathsep.join(str(windows / path) for path in ("System32", "System32/WindowsPowerShell/v1.0")),
    )
    health_url = f"http://127.0.0.1:{port}/api/v1/health"
    with (tmp_path / "previous.log").open("wb") as log, httpx.Client(trust_env=False, timeout=2) as http:
        with subprocess.Popen([str(binary)], cwd=tmp_path, env=env, stdout=log, stderr=subprocess.STDOUT) as previous:
            try:
                deadline = time.monotonic() + 30
                while time.monotonic() < deadline and previous.poll() is None:
                    try:
                        if http.get(health_url).status_code == 200:
                            break
                    except httpx.TransportError:
                        pass
                    time.sleep(0.15)
                else:
                    pytest.fail("the independent test server did not start")

                result = subprocess.run(
                    ["powershell.exe", "-NoProfile", "-ExecutionPolicy", "Bypass", "-File",
                     str(tmp_path / "start.ps1"), "-Port", str(port), "-Mfa", "on", "-NoAssistant"],
                    cwd=tmp_path, env=env, capture_output=True, timeout=75,
                )
                assert result.returncode != 0 and failure in result.stdout + result.stderr
                assert previous.poll() is None
                assert http.get(health_url).json()["status"] == "ok"
                assert (tmp_path / "data/local-mfa.txt").read_text(encoding="ascii") == "off"
                assert not list((tmp_path / "data").glob(".startup-*"))
            finally:
                if previous.poll() is None:
                    previous.terminate()
