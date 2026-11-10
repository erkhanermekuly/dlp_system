"""Send metadata only, never the backup file. Invoked explicitly by the backup/restore operator."""

import argparse, hashlib, json, os, time
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlsplit
from uuid import uuid4
import httpx


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--server", required=True)
    p.add_argument("--archive", required=True)
    p.add_argument("--kind", choices=["backup", "restore"], default="backup")
    p.add_argument("--status", choices=["succeeded", "failed"], default="succeeded")
    p.add_argument("--verification", default="")
    p.add_argument("--receipt", required=True, help="Local JSON metadata receipt for safe retries")
    args = p.parse_args()
    server = urlsplit(args.server)
    if server.scheme != "https" and not (
        server.scheme == "http" and server.hostname in ("127.0.0.1", "localhost", "::1")
    ):
        raise SystemExit("HTTPS required")
    token = os.getenv("DLP_BACKUP_REPORT_TOKEN", "")
    if not token and os.getenv("DLP_BACKUP_REPORT_TOKEN_FILE"):
        token = Path(os.environ["DLP_BACKUP_REPORT_TOKEN_FILE"]).read_text().strip()
    if not token:
        raise SystemExit("Set protected DLP_BACKUP_REPORT_TOKEN or DLP_BACKUP_REPORT_TOKEN_FILE")
    receipt = Path(args.receipt)
    if receipt.resolve() == Path(args.archive).resolve():
        raise SystemExit("Receipt must differ from the archive")
    if receipt.exists():
        payload = json.loads(receipt.read_text(encoding="utf-8"))
        if (
            payload["kind"] != args.kind
            or payload["status"] != args.status
            or payload["archive_name"] != Path(args.archive).name
        ):
            raise SystemExit("Receipt belongs to a different job; use a new receipt path")
    else:
        path = Path(args.archive)
        digest = hashlib.sha256()
        size = 0
        if path.exists():
            with path.open("rb") as f:
                for block in iter(lambda: f.read(1024 * 1024), b""):
                    digest.update(block)
                    size += len(block)
        elif args.status == "succeeded":
            raise SystemExit("Successful job requires an existing nonempty archive")
        payload = {
            "run_id": str(uuid4()),
            "kind": args.kind,
            "status": args.status,
            "occurred_at": datetime.now(timezone.utc).isoformat(),
            "archive_name": path.name,
            "sha256": digest.hexdigest(),
            "size": size,
            "verification": args.verification,
        }
        receipt.parent.mkdir(parents=True, exist_ok=True)
        with receipt.open("x", encoding="utf-8") as f:
            json.dump(payload, f)
        receipt.chmod(0o600)
    with httpx.Client(timeout=30, headers={"Authorization": "Bearer " + token}) as client:
        for attempt in range(3):
            try:
                result = client.post(args.server.rstrip("/") + "/api/v1/operations/backups/report", json=payload)
                result.raise_for_status()
                print("Backup metadata acknowledged; archive contents were not sent.")
                return
            except httpx.HTTPError:
                if attempt == 2:
                    raise
                time.sleep(2**attempt)


if __name__ == "__main__":
    main()
