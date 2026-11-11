"""The operational monitor runs inside the server; a test asks it for one pass, optionally at a given moment."""

from harness import hook


def evaluate(db=None, clock=None):
    if db is not None:
        db.rollback()  # do not hold a read snapshot while the server writes
    return hook("monitor-evaluate", {"clock": clock.isoformat() if clock else None})
