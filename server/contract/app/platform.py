"""Canonical JSON, as a client of the API computes it when it signs or verifies a document."""

import json


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
