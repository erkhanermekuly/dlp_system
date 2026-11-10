"""Dedicated local E2E fixture server, isolated from the real local database."""

import os
from pathlib import Path

os.environ["DATABASE_URL"] = "sqlite:///./data/browser-tests-v020.db"
os.environ["DLP_ADMIN_PASSWORD"] = Path("data/local-admin.txt").read_text().strip()
os.environ["DLP_KEY_FILE"] = "./data/browser-mfa.key"
os.environ["DLP_AUDIT_KEY_FILE"] = "./data/browser-audit.key"
os.environ["DLP_EVIDENCE_KEY_FILE"] = "./data/browser-evidence.key"
os.environ["REQUIRE_MFA"] = "false"
from app.seed_demo import seed

seed()
if __name__ == "__main__":
    import uvicorn

    uvicorn.run("app.main:app", host="127.0.0.1", port=8001)
