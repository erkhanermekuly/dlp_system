"""Explicit host-administrator break-glass command. Password is read from terminal, not argv."""

import argparse, getpass
from sqlalchemy import select, delete
from .database import Session, User, LoginSession, UserSecurity
from .main import PASSWORD, audit

p = argparse.ArgumentParser()
p.add_argument("--username", required=True)
p.add_argument("--reason", required=True)
p.add_argument("--reset-mfa", action="store_true")
args = p.parse_args()
password = getpass.getpass("New password (14+ characters): ")
if len(password) < 14:
    raise SystemExit("Password too short")
with Session() as db:
    u = db.scalar(select(User).where(User.username == args.username))
    if not u:
        raise SystemExit("User not found")
    u.password = PASSWORD.hash(password)
    u.locked_until = 0
    u.failures = 0
    security = db.get(UserSecurity, u.id)
    if not security:
        security = UserSecurity(user_id=u.id)
        db.add(security)
    security.must_change_password = True
    if args.reset_mfa:
        u.mfa_enabled = False
        u.mfa_secret = ""
        u.last_totp = 0
        security.recovery_hashes = []
    db.execute(delete(LoginSession).where(LoginSession.user_id == u.id))
    audit(db, "host-admin", "auth.break_glass", u.username, {"reason": args.reason, "mfa_reset": args.reset_mfa})
    db.commit()
print("Account recovered; sessions revoked; operation audited.")
