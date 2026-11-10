"""Fixture server for the browser scenarios: synthetic DEMO data in a fresh temporary directory.

    python backend/tests/run_demo_server.py      # http://127.0.0.1:8001, stops with Ctrl+C

`npm run test:ui` in frontend/ starts and stops this server by itself (see frontend/playwright.config.ts).

Nothing is read from or written to data/: the database, the keys and the administrator password are
throwaway, and every start begins from the same seeded state, so the scenarios can be repeated.
The console is served from frontend/dist, so build it first (`npm run build`).
"""

import atexit
import os
import shutil
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
# Synthetic credential of the throwaway fixture; frontend/tests/helpers.ts uses the same constant.
FIXTURE_ADMIN_PASSWORD = "Browser-Fixture-Password-123!"


def main() -> None:
    work = Path(tempfile.mkdtemp(prefix="dlp-browser-fixture-"))
    atexit.register(shutil.rmtree, work, ignore_errors=True)
    os.environ.update(
        {
            "DATABASE_URL": "sqlite:///" + (work / "fixture.db").as_posix(),
            "DLP_ADMIN_PASSWORD": os.environ.get("DLP_FIXTURE_PASSWORD", FIXTURE_ADMIN_PASSWORD),
            "DLP_KEY_FILE": str(work / "mfa.key"),
            "DLP_AUDIT_KEY_FILE": str(work / "audit.key"),
            "DLP_EVIDENCE_KEY_FILE": str(work / "evidence.key"),
            "REQUIRE_MFA": "false",
            # The scenarios assert exact alert lists; the background monitor would add its own between steps.
            "DLP_MONITOR_ENABLED": "false",
        }
    )
    sys.path.insert(0, str(ROOT / "backend"))
    os.chdir(work)

    from app.seed_demo import seed

    seed()

    import uvicorn

    port = int(os.environ.get("DLP_FIXTURE_PORT", "8001"))
    print(f"Fixture server with synthetic DEMO data: http://127.0.0.1:{port} (data in {work})", flush=True)
    uvicorn.run("app.main:app", host="127.0.0.1", port=port, log_level="warning")


if __name__ == "__main__":
    main()
