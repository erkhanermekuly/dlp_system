"""Explicit log adapters. Observe existing logs; never claim to intercept or block traffic."""

import argparse, hashlib, json, os, re, time
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlsplit
from uuid import uuid5, NAMESPACE_URL
import httpx


def parse_line(format, line, source_id):
    if format == "jsonl":
        value = json.loads(line)
        return {
            "event_id": str(uuid5(NAMESPACE_URL, source_id)),
            "event_type": value["event_type"],
            "occurred_at": value["occurred_at"],
            "username": value.get("username", ""),
            "details": value.get("details", {}) | {"enforcement_status": "audit"},
        }
    if format == "squid":
        fields = line.split()
        if len(fields) < 10:
            raise ValueError("Expected native Squid access.log format")
        timestamp, elapsed, client, result, size, method, url, identity = fields[:8]
        domain = urlsplit(url if "://" in url else "//" + url).hostname or ""
        return {
            "event_id": str(uuid5(NAMESPACE_URL, source_id)),
            "event_type": "web.request_observed",
            "occurred_at": datetime.fromtimestamp(float(timestamp), timezone.utc).isoformat(),
            "username": "" if identity == "-" else identity[:200],
            "details": {
                "domain": domain,
                "method": method,
                "client_ip": client,
                "proxy_result": result,
                "response_bytes": int(size),
                "elapsed_ms": int(elapsed),
                "enforcement_status": "audit",
                "inspection_status": "not_inspected",
            },
        }
    if format == "postfix-json":
        value = json.loads(line)
        message = value["message"]
        match = re.search(
            r"postfix/[^\[]+\[\d+\]:\s+([A-Za-z0-9]+):.*?to=<[^@<>]+@([^<>]+)>.*?status=(sent|deferred|bounced)",
            message,
        )
        if not match:
            return None
        queue_id, domain, status = match.groups()
        timestamp = datetime.fromisoformat(value["timestamp"].replace("Z", "+00:00"))
        if timestamp.tzinfo is None:
            raise ValueError("Timestamp must include timezone")
        return {
            "event_id": str(uuid5(NAMESPACE_URL, source_id)),
            "event_type": "email.delivery_observed",
            "occurred_at": timestamp.astimezone(timezone.utc).isoformat(),
            "username": "",
            "details": {
                "domain": domain.lower(),
                "queue_id": queue_id,
                "delivery_status": status,
                "enforcement_status": "audit",
                "inspection_status": "not_inspected",
            },
        }
    raise ValueError("Unknown format")


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--server", required=True)
    p.add_argument("--integration-id", required=True)
    p.add_argument("--endpoint-id", required=True)
    p.add_argument("--file", required=True)
    p.add_argument("--checkpoint", required=True)
    p.add_argument("--format", choices=["jsonl", "squid", "postfix-json"], default="jsonl")
    p.add_argument("--follow", action="store_true")
    args = p.parse_args()
    server = urlsplit(args.server)
    if server.scheme != "https" and not (
        server.scheme == "http" and server.hostname in ("127.0.0.1", "localhost", "::1")
    ):
        raise SystemExit("HTTPS required")
    token = os.environ.get("DLP_INTEGRATION_TOKEN")
    if not token:
        raise SystemExit("Set DLP_INTEGRATION_TOKEN in protected environment")
    path = Path(args.file).resolve()
    checkpoint = Path(args.checkpoint)
    if path == checkpoint.resolve():
        raise SystemExit("Checkpoint must differ from source log")
    checkpoint.parent.mkdir(parents=True, exist_ok=True)
    state = json.loads(checkpoint.read_text()) if checkpoint.exists() else {}
    with httpx.Client(
        base_url=args.server.rstrip("/"), headers={"Authorization": "Bearer " + token}, timeout=30
    ) as client:
        while True:
            stat = path.stat()
            identity = f"{stat.st_dev}:{stat.st_ino}"
            offset = (
                state.get("offset", 0)
                if state.get("identity") == identity and stat.st_size >= state.get("offset", 0)
                else 0
            )
            with path.open("rb") as file:
                file.seek(offset)
                while True:
                    start = file.tell()
                    raw = file.readline(65537)
                    if not raw:
                        break
                    if len(raw) > 65536:
                        raise SystemExit(f"Log line exceeds 64 KiB at offset {start}; checkpoint not advanced")
                    if not raw.endswith(b"\n") and args.follow:
                        break
                    source = f"{args.integration_id}:{identity}:{start}:{hashlib.sha256(raw).hexdigest()}"
                    event = parse_line(args.format, raw.decode("utf-8"), source)
                    if event:
                        response = client.post(
                            f"/api/v1/integrations/{args.integration_id}/events/{args.endpoint_id}",
                            json={"events": [event]},
                        )
                        response.raise_for_status()
                        ack = response.json()
                        if event["event_id"] not in ack.get("accepted", []) + ack.get("duplicates", []):
                            raise RuntimeError("No acknowledgement; checkpoint retained")
                    state = {"identity": identity, "offset": file.tell()}
                    temporary = checkpoint.with_suffix(checkpoint.suffix + ".tmp")
                    temporary.write_text(json.dumps(state))
                    temporary.replace(checkpoint)
            if not args.follow:
                break
            time.sleep(2)


if __name__ == "__main__":
    main()
