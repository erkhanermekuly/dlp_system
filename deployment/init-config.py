"""Generate independent deployment secrets without printing them or overwriting a configuration."""

import os
import secrets
import subprocess
import tempfile
from pathlib import Path
from cryptography.fernet import Fernet

def write_new_config(path: Path, content: str) -> None:
    if os.name == "nt":
        # Restrict the staging directory before creating a file that contains secrets. Renaming on the same
        # volume keeps the file's access control and refuses to replace an existing destination on Windows.
        user = os.environ["USERNAME"]
        domain = os.environ.get("USERDOMAIN")
        principal = f"{domain}\\{user}" if domain else user
        with tempfile.TemporaryDirectory(prefix=".dlp-config-", dir=path.parent) as directory:
            subprocess.run(
                ["icacls", directory, "/inheritance:r", "/grant:r", principal + ":(OI)(CI)(F)"],
                check=True,
                capture_output=True,
            )
            staged = Path(directory) / ".env"
            with staged.open("x", encoding="utf-8") as stream:
                stream.write(content)
            staged.rename(path)
        return

    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(descriptor, "w", encoding="utf-8") as stream:
        os.fchmod(stream.fileno(), 0o600)
        stream.write(content)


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
try:
    write_new_config(Path(".env"), "\n".join(f"{key}={value}" for key, value in values.items()) + "\n")
except FileExistsError:
    raise SystemExit(".env exists; refusing to overwrite secrets") from None
print(
    "Created protected .env with independent secrets. Configure TLS and optional release public key before deployment."
)
