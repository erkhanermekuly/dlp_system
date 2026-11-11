"""Generate independent deployment secrets without printing them or overwriting a configuration."""

import os, secrets, subprocess
from pathlib import Path
from cryptography.fernet import Fernet

path = Path(".env")
if path.exists():
    raise SystemExit(".env exists; refusing to overwrite secrets")
values = {
    k: secrets.token_urlsafe(36)
    for k in [
        "POSTGRES_PASSWORD",
        "DLP_DB_PASSWORD",
        "DLP_ADMIN_PASSWORD",
        "DLP_AUDIT_KEY",
        "DLP_METRICS_TOKEN",
        "DLP_BACKUP_REPORT_TOKEN",
    ]
}
values["MFA_ENCRYPTION_KEY"] = Fernet.generate_key().decode()
values["DLP_EVIDENCE_KEY"] = Fernet.generate_key().decode()
values["DLP_RECORDING_KEY"] = secrets.token_hex(32)
values["DLP_RELEASE_PUBLIC_KEY"] = ""
with path.open("x", encoding="utf-8") as f:
    f.write("\n".join(k + "=" + v for k, v in values.items()) + "\n")
path.chmod(0o600)
if os.name == "nt":
    principal = os.environ.get("USERDOMAIN", "") + "\\" + os.environ["USERNAME"]
    subprocess.run(
        ["icacls", str(path), "/inheritance:r", "/grant:r", principal + ":(F)"], check=True, capture_output=True
    )
print(
    "Created protected .env with independent secrets. Configure TLS and optional release public key before deployment."
)
