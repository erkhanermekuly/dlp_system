"""Explicit maintenance command. Default is a preview; --apply must be configured by operations."""

import argparse, json
from .database import Session
from .enterprise import retention_plan, retention_purge_expired
from .platform import signed_audit

p = argparse.ArgumentParser()
p.add_argument("--apply", action="store_true")
args = p.parse_args()
with Session() as db:
    config, counts = retention_plan(db)
    if args.apply:
        counts = retention_purge_expired(db)
        signed_audit(db, "maintenance", "retention.purged", "", counts)
        db.commit()
    print(json.dumps({"applied": args.apply, "counts": counts, "retention": config}))
