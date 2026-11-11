"""State of the mail channel of the server."""

from harness import hook


def wait_idle(timeout=5.0):
    return hook("mail-idle", {"timeout": timeout})["idle"]


def status():
    return hook("mail-status")
