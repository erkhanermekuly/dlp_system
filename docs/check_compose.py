"""Validate Compose interpolation without real deployment credentials."""

import os
import subprocess

env = os.environ | {
    key: "validation-only-not-a-secret"
    for key in [
        "POSTGRES_PASSWORD",
        "DLP_DB_PASSWORD",
        "DLP_ADMIN_PASSWORD",
        "MFA_ENCRYPTION_KEY",
        "DLP_EVIDENCE_KEY",
        "DLP_AUDIT_KEY",
        "DLP_RECORDING_KEY",
        "DLP_METRICS_TOKEN",
    ]
}
subprocess.run(["docker", "compose", "config", "--quiet"], env=env, check=True)
