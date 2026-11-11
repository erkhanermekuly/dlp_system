"""What the tests knew as the application module: the server itself runs as a separate process (see harness.py)."""

import os

from harness import TestClient, hook, rate_windows  # noqa: F401

app = object()  # TestClient(app) keeps its old shape

# The mode the server was started with; tests change it through the monkeypatch fixture (conftest.py).
MFA_MODE = (os.getenv("DLP_MFA") or ("required" if os.getenv("REQUIRE_MFA", "true").lower() == "true" else "optional")).lower()
MFA_REQUIRED = MFA_MODE == "required"
