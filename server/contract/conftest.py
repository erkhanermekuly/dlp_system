"""pytest configuration of the contract tests: environment first, then the server, then the tests."""

import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import harness  # noqa: E402

harness.configure_environment()
harness.start()

import pytest  # noqa: E402

import app.main as main  # noqa: E402


def _push_mfa_mode():
    mode = "off" if main.MFA_MODE == "off" and not main.MFA_REQUIRED else "required" if main.MFA_REQUIRED else "optional"
    harness.hook("mfa-mode", {"mode": mode})


class _MonkeyPatch:
    """pytest's monkeypatch, extended to the server process: environment variables and the MFA mode
    changed by a test are changed in the running server too, and put back afterwards."""

    def __init__(self, inner):
        self._inner = inner
        self._environment = {}

    def _remember(self, name):
        self._environment.setdefault(name, os.environ.get(name))

    def setenv(self, name, value, prepend=None):
        self._remember(name)
        self._inner.setenv(name, value, prepend)
        harness.hook("env", {"name": name, "value": os.environ[name]})

    def delenv(self, name, raising=True):
        self._remember(name)
        self._inner.delenv(name, raising)
        harness.hook("env", {"name": name, "value": None})

    def setattr(self, target, name=None, value=None, raising=True):
        if isinstance(target, str) and value is None and name is not None and "." in target:
            self._inner.setattr(target, name, raising=raising)  # the "module.attribute", value form
        else:
            self._inner.setattr(target, name, value, raising=raising)
        _push_mfa_mode()

    def __getattr__(self, name):
        return getattr(self._inner, name)

    def restore(self):
        self._inner.undo()
        for name, value in self._environment.items():
            harness.hook("env", {"name": name, "value": value})
        _push_mfa_mode()


@pytest.fixture
def monkeypatch(monkeypatch):
    patched = _MonkeyPatch(monkeypatch)
    yield patched
    patched.restore()


@pytest.hookimpl(hookwrapper=True)
def pytest_runtest_makereport(item, call):
    outcome = yield
    report = outcome.get_result()
    if report.when == "call" and report.failed:
        report.sections.append(("dlp-server log (tail)", harness.server_log()))
