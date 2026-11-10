import csv
import hashlib
import io
import os
import secrets
import time
import base64
import subprocess
import sys
import asyncio
from collections import defaultdict, deque
from contextlib import asynccontextmanager, suppress
from datetime import datetime, timezone, timedelta
from pathlib import Path
from typing import Literal
from uuid import UUID, uuid4

import pyotp
from cryptography.fernet import Fernet
from fastapi import FastAPI, Depends, HTTPException, Request, Response, UploadFile
from fastapi.responses import JSONResponse, StreamingResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field, AwareDatetime
from pwdlib import PasswordHash
from sqlalchemy import select, update, func, text, cast, String, literal_column
from sqlalchemy.exc import IntegrityError
from .database import (
    Base,
    engine,
    Session,
    User,
    LoginSession,
    Enrollment,
    Endpoint,
    Policy,
    PolicyVersion,
    Event,
    Incident,
    Audit,
    now,
    uid,
)
from .rules import PolicyInput, assigned, evaluate  # PolicyInput.model_fields supplies defaults for older configs
from .database import Publication, UserSecurity, Notification, TrustedDevice, PolicyReview, EnrollmentReceipt
from .database import EndpointGroup, EndpointGroupMember, IncidentEvent, IncidentAction, PolicyAssignment, UserRole
from .platform import (
    signed_audit,
    initialize_publications,
    active_policies,
    publish,
    trusted,
    notify_incident,
    block_publish_error,
)
from .classification import minimize_metadata
from .notifier import notify as mail_notify
from .operations_api import access_version, bump_access_revision
from .watchdog import monitor_loop, configuration as monitor_configuration
from .registry import (
    sync_rbac,
    effective,
    set_roles,
    ensure_department,
    ensure_group,
    set_groups,
    note_version,
    target_version,
    ensure_target_version,
    version_tuple,
    record_device,
    replace_assignments,
)

APP_VERSION = "0.5.0"
# Names written to the audit log by the platform itself; people cannot register them as logins.
SERVICE_ACTORS = ("system", "monitor", "agent", "backup-service", "maintenance", "demo-fixture")

PASSWORD = PasswordHash.recommended()
ROLES = {
    "system_admin": {
        "read",
        "devices",
        "users",
        "audit",
        "export",
        "reports",
        "policies",
        "publish",
        "investigate",
        "evidence",
        "settings",
        "integrations",
        "updates",
    },
    "dlp_admin": {"read", "devices", "policies", "publish", "audit", "reports", "export", "integrations"},
    "analyst": {"read", "investigate", "reports", "export", "evidence"},
    "auditor": {"read", "audit", "reports"},
    "manager": {"reports"},
    "endpoint_user": set(),
}
PRIVILEGED = {"system_admin", "dlp_admin"}
COOKIE_SECURE = os.getenv("COOKIE_SECURE", "false").lower() == "true"
# Two-factor authentication for console accounts:
#   required - privileged roles cannot open any section until they set it up (the default, and the network deployment);
#   optional - nobody is forced, anyone may turn it on for their own account;
#   off      - not required and not offered: the setup endpoints refuse and the console shows nothing about it.
# An account that already has MFA turned on keeps being asked for its code in every mode: switching the
# installation to "off" never silently weakens an account. DLP_MFA wins; REQUIRE_MFA is the older two-state switch.
MFA_MODE = (
    os.getenv("DLP_MFA") or ("required" if os.getenv("REQUIRE_MFA", "true").lower() == "true" else "optional")
).lower()
if MFA_MODE not in ("required", "optional", "off"):
    raise RuntimeError("DLP_MFA must be required, optional or off")
MFA_REQUIRED = MFA_MODE == "required"


def mfa_available():
    """MFA can be set up on this installation. Read at call time so that tests can switch the mode."""
    return MFA_MODE != "off"


def cipher():
    key = os.getenv("MFA_ENCRYPTION_KEY")
    if not key:
        path = Path(os.getenv("DLP_KEY_FILE", "./data/mfa.key"))
        path.parent.mkdir(parents=True, exist_ok=True)
        if not path.exists():
            try:
                with path.open("xb") as f:
                    f.write(Fernet.generate_key())
                path.chmod(0o600)
            except FileExistsError:
                pass
        key = path.read_bytes()
    return Fernet(key.encode() if isinstance(key, str) else key)


def digest(value):
    return hashlib.sha256(value.encode()).hexdigest()


def audit(db, actor, action, target="", details=None):
    signed_audit(db, actor, action, target, details)


def get_db():
    with Session() as db:
        yield db


@asynccontextmanager
async def lifespan(app):
    if os.getenv("AUTO_CREATE_SCHEMA", "true").lower() == "true":
        Base.metadata.create_all(engine)
    with Session() as db:
        if not db.scalar(select(User).limit(1)):
            password = os.getenv("DLP_ADMIN_PASSWORD")
            if not password or len(password) < 12:
                raise RuntimeError("Задайте DLP_ADMIN_PASSWORD длиной не менее 12 символов")
            db.add(User(username="admin", name="Администратор", password=PASSWORD.hash(password), role="system_admin"))
            audit(db, "system", "system.initialized")
            db.commit()
        sync_rbac(db, ROLES)
        ensure_target_version(db)
        db.commit()
        initialize_publications(db)
    monitor = (
        asyncio.create_task(monitor_loop()) if os.getenv("DLP_MONITOR_ENABLED", "true").lower() == "true" else None
    )
    try:
        yield
    finally:
        if monitor:
            monitor.cancel()
            with suppress(asyncio.CancelledError):
                await monitor


app = FastAPI(title="University DLP", version=APP_VERSION, lifespan=lifespan)
rate_windows = defaultdict(deque)


@app.middleware("http")
async def guards(request: Request, call_next):
    correlation = str(uuid4())
    request.state.correlation = correlation
    if request.url.path == "/api/v1/agent-releases" and request.method == "POST":
        # Reject unauthenticated large uploads before buffering their body.
        try:
            with Session() as upload_db:
                upload_user = current(request, upload_db)
                permitted("updates")(upload_user, upload_db)
        except HTTPException as exc:
            return JSONResponse({"detail": exc.detail}, exc.status_code)
    if request.url.path in (
        "/api/v1/auth/login",
        "/api/v1/agents/enroll",
        "/api/v1/auth/mfa/confirm",
        "/api/v1/auth/mfa/setup",
        "/api/v1/auth/password",
        "/api/v1/auth/recovery-codes",
    ):
        key = ((request.client.host if request.client else ""), request.url.path)
        window = rate_windows[key]
        epoch = time.monotonic()
        while window and window[0] < epoch - 60:
            window.popleft()
        if len(window) >= 20:
            return JSONResponse({"detail": "Слишком много попыток. Повторите через минуту."}, 429)
        window.append(epoch)
        if len(rate_windows) > 10000:
            for k in list(rate_windows):
                if not rate_windows[k] or rate_windows[k][-1] < epoch - 60:
                    del rate_windows[k]
    if request.method in ("POST", "PUT", "PATCH", "DELETE"):
        origin = request.headers.get("origin")
        if origin and origin != str(request.base_url).rstrip("/"):
            return JSONResponse({"detail": "Недопустимый Origin"}, 403)
    # Bound actual streamed body, including chunked requests (not only Content-Length).
    if request.url.path.startswith("/api/") and request.method in ("POST", "PUT", "PATCH"):
        chunks, size = [], 0
        async for chunk in request.stream():
            size += len(chunk)
            if size > (100 * 1024 * 1024 if request.url.path == "/api/v1/agent-releases" else 2 * 1024 * 1024):
                return JSONResponse({"detail": "Запрос превышает 2 MiB"}, 413)
            chunks.append(chunk)
        request._body = b"".join(chunks)
    response = await call_next(request)
    response.headers.update(
        {
            "X-Request-ID": correlation,
            "X-Content-Type-Options": "nosniff",
            "X-Frame-Options": "DENY",
            "Referrer-Policy": "same-origin",
            "Cache-Control": "no-store",
            "Content-Security-Policy": "default-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'",
        }
    )
    return response


def current(request: Request, db=Depends(get_db)):
    token = request.cookies.get("dlp_session", "")
    s = db.get(LoginSession, digest(token))
    epoch = int(time.time())
    if not s or epoch - s.last_seen > 1800 or epoch - s.created > 28800:
        raise HTTPException(401, "Сессия завершена. Войдите снова.")
    u = db.get(User, s.user_id)
    if not u or not u.enabled:
        raise HTTPException(401, "Учётная запись отключена")
    s.last_seen = epoch
    db.commit()
    return u


def permitted(permission):
    def check(u=Depends(current), db=Depends(get_db)):
        roles, permissions = effective(db, u)
        if MFA_REQUIRED and roles & PRIVILEGED and not u.mfa_enabled:
            raise HTTPException(403, "Сначала настройте MFA в разделе «Профиль и безопасность»")
        security = db.get(UserSecurity, u.id)
        if security and security.must_change_password:
            raise HTTPException(403, "Смените временный пароль в настройках")
        if permission not in permissions:
            raise HTTPException(403, "Недостаточно полномочий")
        return u

    return check


def department_scope(db, u):
    """Roles without the general `read` permission (руководитель подразделения) see only their own department."""
    return None if "read" in effective(db, u)[1] else u.department


def agent(request: Request, db=Depends(get_db)):
    header = request.headers.get("authorization", "")
    if not header.startswith("Bearer "):
        raise HTTPException(401, "Требуется токен агента")
    endpoint = db.scalar(
        select(Endpoint).where(
            Endpoint.token_hash == digest(header[7:]), Endpoint.enabled == True, Endpoint.registered == True
        )
    )
    if not endpoint:
        raise HTTPException(401, "Регистрация агента отозвана")
    return endpoint


class LoginInput(BaseModel):
    username: str = Field(max_length=100)
    password: str = Field(max_length=200)
    otp: str = Field(default="", max_length=64)


@app.post("/api/v1/auth/login")
def login(body: LoginInput, response: Response, db=Depends(get_db)):
    u = db.scalar(select(User).where(User.username == body.username).with_for_update())
    epoch = int(time.time())
    if u and u.locked_until > epoch:
        raise HTTPException(429, "Вход временно заблокирован на 15 минут")
    ok = PASSWORD.verify(body.password, u.password) if u else PASSWORD.verify(body.password, DUMMY_HASH)
    valid_otp = True
    step = epoch // 30
    if u and u.enabled and ok and u.mfa_enabled and not body.otp.strip():
        # First step of a two-step sign-in: the password is right, now the console asks for the code.
        # Not a failed attempt; the form shows the code field only for accounts that need it.
        db.rollback()
        return JSONResponse({"detail": "Введите код двухфакторной аутентификации", "mfa_required": True}, 401)
    if u and u.mfa_enabled:
        totp = pyotp.TOTP(cipher().decrypt(u.mfa_secret.encode()).decode())
        valid_otp = totp.verify(body.otp) and step > u.last_totp
        security = db.get(UserSecurity, u.id)
        code_hash = digest(body.otp.replace("-", "").strip())
        if not valid_otp and security and code_hash in security.recovery_hashes:
            valid_otp = True
            security.recovery_hashes = [h for h in security.recovery_hashes if h != code_hash]
            audit(db, u.username, "auth.recovery_used")
    if not u or not u.enabled or not ok or not valid_otp:
        if u:
            u.failures += 1
            if u.failures >= 5:
                u.locked_until = epoch + 900
                u.failures = 0
        audit(db, body.username, "auth.failed")
        db.commit()
        raise HTTPException(401, "Неверные данные входа или код MFA")
    u.failures = 0
    if u.mfa_enabled:
        u.last_totp = step
    token = secrets.token_urlsafe(48)
    db.add(LoginSession(token_hash=digest(token), user_id=u.id, created=epoch, last_seen=epoch))
    audit(db, u.username, "auth.login")
    db.commit()
    response.set_cookie("dlp_session", token, httponly=True, secure=COOKIE_SECURE, samesite="strict", max_age=28800)
    return user_json(u)


DUMMY_HASH = PASSWORD.hash(secrets.token_urlsafe(24))


def user_json(u):
    with Session() as db:
        security = db.get(UserSecurity, u.id)
        must_change = bool(security and security.must_change_password)
        access_token = access_version(u, db)
        roles, permissions = effective(db, u)
    return {
        "id": u.id,
        "username": u.username,
        "name": u.name,
        "role": u.role,
        "roles": sorted(roles),
        "department": u.department,
        "enabled": u.enabled,
        "mfa_enabled": u.mfa_enabled,
        "mfa_required": MFA_REQUIRED and bool(roles & PRIVILEGED),
        "mfa_available": mfa_available(),
        "must_change_password": must_change,
        "permissions": sorted(permissions),
        "access_version": access_token,
    }


@app.get("/api/v1/auth/me")
def me(u=Depends(current)):
    return user_json(u)


@app.post("/api/v1/auth/logout")
def logout(request: Request, response: Response, u=Depends(current), db=Depends(get_db)):
    s = db.get(LoginSession, digest(request.cookies.get("dlp_session", "")))
    if s:
        db.delete(s)
    audit(db, u.username, "auth.logout")
    db.commit()
    response.delete_cookie("dlp_session")
    return {"ok": True}


@app.post("/api/v1/auth/mfa/setup")
def mfa_setup(u=Depends(current), db=Depends(get_db)):
    if not mfa_available():
        raise HTTPException(409, "Двухфакторная аутентификация выключена на этом сервере")
    if u.mfa_enabled:
        raise HTTPException(409, "MFA уже настроена")
    secret = pyotp.random_base32()
    u.mfa_secret = cipher().encrypt(secret.encode()).decode()
    db.add(u)
    audit(db, u.username, "auth.mfa_setup")
    db.commit()
    return {"secret": secret, "uri": pyotp.TOTP(secret).provisioning_uri(u.username, issuer_name="University DLP")}


class OTPInput(BaseModel):
    otp: str = Field(max_length=10)


@app.post("/api/v1/auth/mfa/confirm")
def mfa_confirm(body: OTPInput, u=Depends(current), db=Depends(get_db)):
    if not mfa_available():
        raise HTTPException(409, "Двухфакторная аутентификация выключена на этом сервере")
    if (
        u.mfa_enabled
        or not u.mfa_secret
        or not pyotp.TOTP(cipher().decrypt(u.mfa_secret.encode()).decode()).verify(body.otp)
    ):
        raise HTTPException(400, "Код не принят")
    u.mfa_enabled = True
    u.last_totp = int(time.time()) // 30
    db.add(u)
    audit(db, u.username, "auth.mfa_enabled")
    db.commit()
    return {"ok": True}


class UserInput(BaseModel):
    username: str = Field(min_length=3, max_length=100, pattern=r"^[a-zA-Z0-9._-]+$")
    name: str = Field(min_length=2, max_length=200)
    password: str = Field(min_length=12, max_length=200)
    role: Literal["system_admin", "dlp_admin", "analyst", "auditor", "manager", "endpoint_user"]
    department: str = Field(default="", max_length=200)
    # A user may hold several roles; permissions are the union of all of them.
    extra_roles: list[Literal["system_admin", "dlp_admin", "analyst", "auditor", "manager", "endpoint_user"]] = Field(
        default_factory=list, max_length=5
    )


@app.get("/api/v1/users")
def users(u=Depends(permitted("users")), db=Depends(get_db)):
    return [user_json(x) for x in db.scalars(select(User))]


@app.post("/api/v1/users", status_code=201)
def add_user(body: UserInput, u=Depends(permitted("users")), db=Depends(get_db)):
    if "manager" in {body.role, *body.extra_roles} and not body.department:
        raise HTTPException(422, "Руководителю требуется подразделение")
    if body.username.lower() in SERVICE_ACTORS:
        raise HTTPException(422, "Это имя занято служебными записями журнала аудита")
    if db.scalar(select(User).where(User.username == body.username)):
        raise HTTPException(409, "Имя уже занято")
    x = User(**body.model_dump(exclude={"password", "extra_roles"}), password=PASSWORD.hash(body.password))
    db.add(x)
    db.flush()
    roles = set_roles(db, x, body.extra_roles)
    ensure_department(db, body.department)
    audit(db, u.username, "user.created", body.username, {"role": body.role, "roles": roles})
    db.commit()
    return user_json(x)


class EnabledInput(BaseModel):
    enabled: bool


@app.patch("/api/v1/users/{user_id}")
def edit_user(user_id: str, body: EnabledInput, u=Depends(permitted("users")), db=Depends(get_db)):
    if db.bind.dialect.name == "sqlite":
        db.execute(text("UPDATE users SET enabled=enabled WHERE 0=1"))
    administrators = list(
        db.scalars(
            select(User)
            .where(User.enabled == True, User.role == "system_admin")
            .order_by(User.id)
            .with_for_update()
            .execution_options(populate_existing=True)
        )
    )
    actor = db.scalar(select(User).where(User.id == u.id).with_for_update().execution_options(populate_existing=True))
    if not actor or not actor.enabled or "users" not in effective(db, actor)[1]:
        raise HTTPException(403, "Полномочия администратора уже отозваны")
    x = db.scalar(select(User).where(User.id == user_id).with_for_update().execution_options(populate_existing=True))
    if not x:
        raise HTTPException(404)
    if x.id == u.id:
        raise HTTPException(409, "Нельзя отключить собственную учётную запись")
    if not body.enabled and x.enabled and x.role == "system_admin" and len(administrators) <= 1:
        raise HTTPException(409, "Нельзя отключить последнего действующего системного администратора")
    x.enabled = body.enabled
    bump_access_revision(db, x.id)
    if not body.enabled:
        db.execute(__import__("sqlalchemy").delete(LoginSession).where(LoginSession.user_id == x.id))
    audit(db, u.username, "user.enabled" if body.enabled else "user.disabled", x.username)
    db.commit()
    return user_json(x)


class TokenInput(BaseModel):
    department: str = Field(min_length=1, max_length=200)
    group: str = Field(default="Общая", max_length=200)


@app.post("/api/v1/enrollment-tokens")
def enrollment(body: TokenInput, u=Depends(permitted("devices")), db=Depends(get_db)):
    token = secrets.token_urlsafe(32)
    db.add(
        Enrollment(
            token_hash=digest(token), department=body.department, group=body.group, expires=int(time.time()) + 3600
        )
    )
    ensure_department(db, body.department)
    ensure_group(db, body.group)
    audit(db, u.username, "agent.token_created", body.department)
    db.commit()
    return {"token": token, "expires_in": 3600, "single_use": True}


class EnrollInput(BaseModel):
    token: str = Field(max_length=200)
    hostname: str = Field(min_length=1, max_length=200)
    username: str = Field(default="", max_length=200)
    os: str = Field(default="", max_length=200)
    agent_version: str = Field(default="0.1.0", max_length=50)
    agent_key: str = Field(default="", max_length=200, pattern=r"^(|[A-Za-z0-9_-]{43,200})$")


@app.post("/api/v1/agents/enroll", status_code=201)
def enroll(body: EnrollInput, request: Request, db=Depends(get_db)):
    token_hash = digest(body.token)
    receipt = db.get(EnrollmentReceipt, token_hash)
    if receipt and receipt.expires >= time.time() and body.agent_key:
        existing = db.get(Endpoint, receipt.endpoint_id)
        if (
            existing
            and existing.enabled
            and existing.registered
            and secrets.compare_digest(existing.token_hash, digest(body.agent_key))
        ):
            return {"endpoint_id": existing.id, "agent_token": body.agent_key, "poll_seconds": 60}
    token = db.get(Enrollment, token_hash)
    if not token or token.used or token.expires < time.time():
        raise HTTPException(401, "Регистрационный токен недействителен")
    consumed = db.execute(
        update(Enrollment)
        .where(Enrollment.token_hash == token_hash, Enrollment.used == False, Enrollment.expires >= int(time.time()))
        .values(used=True)
    )
    if consumed.rowcount != 1:
        raise HTTPException(409, "Токен уже использован")
    secret = body.agent_key or secrets.token_urlsafe(48)
    x = Endpoint(
        **body.model_dump(exclude={"token", "agent_key"}),
        token_hash=digest(secret),
        department=token.department,
        group=token.group,
        ip=request.client.host if request.client else "",
    )
    db.add(x)
    db.flush()
    set_groups(db, x, [token.group])
    ensure_department(db, token.department)
    note_version(db, body.agent_version)
    if body.agent_key:
        db.add(EnrollmentReceipt(token_hash=token_hash, endpoint_id=x.id, expires=int(time.time()) + 86400))
    audit(db, "agent", "agent.enrolled", x.id, {"hostname": x.hostname})
    db.commit()
    return {"endpoint_id": x.id, "agent_token": secret, "poll_seconds": 60}


def endpoint_json(x, offline_seconds=180):
    seconds = (datetime.now(timezone.utc) - datetime.fromisoformat(x.last_seen)).total_seconds()
    status = (
        "unregistered"
        if not x.registered
        else (
            "disabled"
            if not x.enabled
            else (
                "offline"
                if seconds > offline_seconds
                else (
                    "attention"
                    if any(
                        v.get("status") in ("failed", "unsupported")
                        for v in x.policy_state.values()
                        if isinstance(v, dict)
                    )
                    else "active"
                )
            )
        )
    )
    return {
        k: getattr(x, k)
        for k in (
            "id",
            "hostname",
            "username",
            "ip",
            "os",
            "agent_version",
            "department",
            "group",
            "enrolled_at",
            "last_seen",
            "enabled",
            "registered",
            "policy_state",
            "capabilities",
            "update_state",
        )
    } | {"status": status, "groups": sorted(x.group_names)}


@app.get("/api/v1/endpoints")
def endpoints(
    q: str = "",
    status: str = "",
    department: str = "",
    group: str = "",
    u=Depends(permitted("read")),
    db=Depends(get_db),
):
    stmt = select(Endpoint).order_by(Endpoint.last_seen.desc())
    if q:
        stmt = stmt.where(Endpoint.hostname.ilike("%" + q[:200] + "%"))
    if department:
        stmt = stmt.where(Endpoint.department == department)
    if group:
        members = (
            select(EndpointGroupMember.endpoint_id)
            .join(EndpointGroup, EndpointGroup.id == EndpointGroupMember.group_id)
            .where(EndpointGroup.name == group)
        )
        stmt = stmt.where(Endpoint.id.in_(members) | (Endpoint.group == group))
    offline_seconds = monitor_configuration(db)["offline_seconds"]
    rows = [endpoint_json(x, offline_seconds) for x in db.scalars(stmt.limit(1000))]
    return [x for x in rows if not status or x["status"] == status]


@app.get("/api/v1/endpoints/{endpoint_id}")
def endpoint_detail(endpoint_id: str, u=Depends(permitted("read")), db=Depends(get_db)):
    x = db.get(Endpoint, endpoint_id)
    if not x:
        raise HTTPException(404)
    return endpoint_json(x, monitor_configuration(db)["offline_seconds"]) | {
        "policies": [policy_json(p) for p in active_policies(db) if assigned(p.config, x)]
    }


@app.patch("/api/v1/endpoints/{endpoint_id}")
def endpoint_enabled(endpoint_id: str, body: EnabledInput, u=Depends(permitted("devices")), db=Depends(get_db)):
    x = db.get(Endpoint, endpoint_id)
    if not x:
        raise HTTPException(404)
    x.enabled = body.enabled
    audit(db, u.username, "agent.enabled" if body.enabled else "agent.revoked", x.id)
    db.commit()
    return endpoint_json(x, monitor_configuration(db)["offline_seconds"])


class HeartbeatInput(BaseModel):
    username: str = Field(default="", max_length=200)
    agent_version: str = Field(default="0.1.0", max_length=50)
    policy_state: dict = Field(default_factory=dict, max_length=200)
    capabilities: list[str] = Field(default_factory=list, max_length=20)


@app.post("/api/v1/agents/heartbeat")
def heartbeat(body: HeartbeatInput, request: Request, x=Depends(agent), db=Depends(get_db)):
    x.last_seen = now()
    x.username = body.username
    x.agent_version = body.agent_version
    x.policy_state = body.policy_state
    # This release exposes observation only; unverified enforcement claims are not trusted.
    x.capabilities = [
        v
        for v in body.capabilities
        if v in ("usb.audit", "file.audit", "usb.policy", "file.classification", "user.notice", "removable.write.audit")
    ]
    x.ip = request.client.host if request.client else ""
    db.add(x)
    note_version(db, body.agent_version)
    db.commit()
    return {"server_time": now(), "poll_seconds": 60}


def policy_json(p):
    return p.config | {"id": p.id, "name": p.name, "status": p.status, "version": p.version, "updated_at": p.updated_at}


@app.get("/api/v1/agents/policy")
def agent_policy(x=Depends(agent), db=Depends(get_db)):
    return {"policies": [policy_json(p) for p in active_policies(db) if assigned(p.config, x)], "server_time": now()}


@app.get("/api/v1/policies")
def policies(u=Depends(permitted("read")), db=Depends(get_db)):
    publications = {p.policy_id: p for p in db.scalars(select(Publication))}
    assignments = defaultdict(list)
    for a in db.scalars(select(PolicyAssignment)):
        assignments[a.policy_id].append({"target_type": a.target_type, "target": a.target, "version": a.version})

    def published(p):
        row = publications.get(p.id)
        return row if row and row.enabled else None

    return [
        policy_json(p)
        | {
            "published_version": published(p).version if published(p) else None,
            "published_effective_from": published(p).config.get("effective_from", "") if published(p) else "",
            "assignments": assignments.get(p.id, []),
        }
        for p in db.scalars(select(Policy).order_by(Policy.updated_at.desc()))
    ]


@app.post("/api/v1/policies", status_code=201)
def create_policy(body: PolicyInput, u=Depends(permitted("policies")), db=Depends(get_db)):
    p = Policy(name=body.name, config=body.model_dump())
    db.add(p)
    db.flush()
    db.add(PolicyVersion(policy_id=p.id, version=1, config=p.config, author=u.username))
    audit(db, u.username, "policy.created", p.id)
    db.commit()
    return policy_json(p)


@app.put("/api/v1/policies/{policy_id}")
def edit_policy(
    policy_id: str, body: PolicyInput, expected_version: int, u=Depends(permitted("policies")), db=Depends(get_db)
):
    p = db.scalar(select(Policy).where(Policy.id == policy_id).with_for_update())
    if not p:
        raise HTTPException(404)
    if expected_version != p.version:
        raise HTTPException(409, "Политика уже изменена. Обновите страницу.")
    p.name, p.config, p.version, p.status, p.updated_at = body.name, body.model_dump(), p.version + 1, "draft", now()
    db.add(PolicyVersion(policy_id=p.id, version=p.version, config=p.config, author=u.username))
    audit(db, u.username, "policy.updated", p.id, {"version": p.version})
    db.commit()
    return policy_json(p)


class PolicyStatusInput(BaseModel):
    status: Literal["active", "paused", "archived"]


@app.post("/api/v1/policies/{policy_id}/status")
def policy_status(policy_id: str, body: PolicyStatusInput, u=Depends(permitted("publish")), db=Depends(get_db)):
    p = db.get(Policy, policy_id)
    if not p:
        raise HTTPException(404)
    if body.status == "active":
        error = block_publish_error(db, p.config)
        if error:
            raise HTTPException(422, error)
        if p.config["severity"] == "critical" or p.config["mode"] == "block":
            version = db.scalar(
                select(PolicyVersion).where(PolicyVersion.policy_id == p.id, PolicyVersion.version == p.version)
            )
            review = (
                db.scalar(
                    select(PolicyReview).where(
                        PolicyReview.policy_id == p.id,
                        PolicyReview.version == p.version,
                        PolicyReview.reviewer != version.author,
                    )
                )
                if version
                else None
            )
            if not review:
                raise HTTPException(
                    422, "Критическая или блокирующая политика требует проверки другим администратором для этой версии"
                )
    if body.status == "active":
        for other in active_policies(db, include_scheduled=True):
            if other.id == p.id:
                continue
            keys = (
                "channel",
                "condition",
                "value",
                "department",
                "group",
                "endpoint_ids",
                "exceptions",
                "minimum_matches",
                "inspect_content",
                "usb_action",
                "location",
            )
            # Versions published before a field existed compare by that field's default.
            fields = PolicyInput.model_fields
            if all(p.config.get(k, fields[k].default) == other.config.get(k, fields[k].default) for k in keys):
                raise HTTPException(409, "Совпадает с активной политикой: " + other.name)
    if body.status == "active":
        publish(db, p, u.username)
    else:
        publication = db.get(Publication, p.id)
        if publication:
            publication.enabled = False
        replace_assignments(db, p.id)
    p.status, p.updated_at = body.status, now()
    audit(db, u.username, "policy." + body.status, p.id)
    db.commit()
    return policy_json(p)


@app.get("/api/v1/policies/{policy_id}/versions")
def versions(policy_id: str, u=Depends(permitted("read")), db=Depends(get_db)):
    return [
        {"version": v.version, "config": v.config, "author": v.author, "created_at": v.created_at}
        for v in db.scalars(
            select(PolicyVersion).where(PolicyVersion.policy_id == policy_id).order_by(PolicyVersion.version.desc())
        )
    ]


@app.post("/api/v1/policies/{policy_id}/rollback/{version}")
def rollback(policy_id: str, version: int, u=Depends(permitted("policies")), db=Depends(get_db)):
    p = db.scalar(select(Policy).where(Policy.id == policy_id).with_for_update())
    v = db.scalar(select(PolicyVersion).where(PolicyVersion.policy_id == policy_id, PolicyVersion.version == version))
    if not p or not v:
        raise HTTPException(404)
    p.config, p.name, p.version, p.status, p.updated_at = v.config, v.config["name"], p.version + 1, "draft", now()
    db.add(PolicyVersion(policy_id=p.id, version=p.version, config=p.config, author=u.username))
    audit(db, u.username, "policy.rollback", p.id, {"source_version": version, "new_version": p.version})
    db.commit()
    return policy_json(p)


class TestInput(BaseModel):
    policy: PolicyInput
    event_type: str = Field(max_length=100)
    details: dict = Field(default_factory=dict)


@app.post("/api/v1/policies/test")
def test_policy(body: TestInput, u=Depends(permitted("policies")), db=Depends(get_db)):
    config = body.policy.model_dump()
    return evaluate(config, body.event_type, body.details) | {
        "scope": [x.hostname for x in db.scalars(select(Endpoint)) if assigned(config, x)]
    }


class EventInput(BaseModel):
    event_id: UUID
    event_type: str = Field(pattern=r"^(usb|file|email|web|print|agent)\.[a-z_]+$", max_length=100)
    occurred_at: AwareDatetime
    username: str = Field(default="", max_length=200)
    details: dict = Field(default_factory=dict)


class BatchInput(BaseModel):
    events: list[EventInput] = Field(min_length=1, max_length=100)


@app.post("/api/v1/agents/events:batch")
def ingest(body: BatchInput, x=Depends(agent), db=Depends(get_db)):
    # Serialize per endpoint on PostgreSQL so simultaneous batches cannot create duplicate groups.
    db.scalar(select(Endpoint).where(Endpoint.id == x.id).with_for_update())
    accepted, duplicates, notices, warnings = [], [], [], []
    active = [p for p in active_policies(db) if assigned(p.config, x)]
    # One lookup for the whole batch: which of these identifiers were delivered before, and by whom.
    owners = {
        row[0]: row[1]
        for row in db.execute(
            select(Event.id, Event.endpoint_id).where(Event.id.in_([str(e.event_id) for e in body.events]))
        )
    }
    open_incidents = {}  # policy id -> incident already opened or found for this batch
    for item in body.events:
        event_id = str(item.event_id)
        if event_id in owners:
            if owners[event_id] != x.id:
                raise HTTPException(409, "Идентификатор события занят")
            duplicates.append(event_id)
            continue
        owners[event_id] = x.id  # the same identifier repeated inside one batch is a duplicate too
        details = minimize_metadata(item.details)
        rule_details = dict(item.details)
        if item.event_type.startswith("usb."):
            serial = str(rule_details.get("serial") or "").strip()
            connected = item.event_type in ("usb.volume_connected", "usb.device_connected")
            if serial:
                rule_details["trusted"] = trusted(db, serial, x)
                details["trusted"] = rule_details["trusted"]
            elif connected:
                # A storage device that cannot be identified is not on the trusted list (spec 17, DLP-USB-001).
                rule_details["trusted"] = False
                details["trusted"], details["trust_basis"] = False, "no_serial"
            else:
                # Never accept the agent's own trust claim for other USB observations.
                rule_details.pop("trusted", None)
                details.pop("trusted", None)
            if connected:
                record_device(db, x, rule_details, rule_details["trusted"])
        elif item.event_type.startswith("file.") and rule_details.get("removable") is True:
            # A file written to removable media: the medium's trust comes from the server registry, as for USB events.
            serial = str(rule_details.get("serial") or "").strip()
            rule_details["trusted"] = trusted(db, serial, x) if serial else False
            details["trusted"] = rule_details["trusted"]
            if not serial:
                details["trust_basis"] = "no_serial"
        else:
            # Trust is meaningful only for media; never keep an agent-supplied value on other events.
            rule_details.pop("trusted", None)
            details.pop("trusted", None)
        local_rules = rule_details.get("local_rule_matches")
        local = (
            {(r.get("policy_id"), r.get("version")) for r in local_rules if isinstance(r, dict)}
            if rule_details.get("inspection_status") == "inspected" and isinstance(local_rules, list)
            else set()
        )
        evaluations = []
        for p in active:
            # Content matched locally on the agent still passes the channel and exception checks of the rule.
            evaluations.append(
                (
                    p,
                    evaluate(
                        p.config,
                        item.event_type,
                        rule_details,
                        local_match=bool(p.config.get("inspect_content")) and (p.id, p.version) in local,
                    ),
                )
            )
        matching = [p for p, result in evaluations if result["matched"]]
        if any(result.get("evaluation_status") == "timeout" for p, result in evaluations):
            details["rule_errors"] = ["timeout"]
            details["inspection_status"] = "not_inspected"
        ranks = {"low": 0, "medium": 1, "high": 2, "critical": 3}
        severity = max([p.config["severity"] for p in matching], key=lambda a: ranks[a], default="low")
        requested = item.details.get("enforcement_status", "audit")
        outcome = (
            "unverified"
            if requested == "blocked"
            else "failed" if requested == "failed" or details.get("rule_errors") else "audit"
        )
        event = Event(
            id=event_id,
            endpoint_id=x.id,
            event_type=item.event_type,
            occurred_at=item.occurred_at.astimezone(timezone.utc).isoformat(),
            username=item.username,
            severity=severity,
            outcome=outcome,
            details=details,
            matches=[{"id": p.id, "name": p.name, "version": p.version, "mode": p.config["mode"]} for p in matching],
        )
        db.add(event)
        # Unique event ID + incident mutations commit together. Retried delivery never duplicates incidents.
        try:
            db.flush()
        except IntegrityError:
            db.rollback()
            raise HTTPException(409, "Конкурирующая доставка. Повторите весь пакет.")
        for p in matching:
            if not p.config.get("create_incident", True):
                continue
            cutoff = (datetime.now(timezone.utc) - timedelta(hours=1)).isoformat()
            incident = open_incidents.get(p.id) or db.scalar(
                select(Incident)
                .where(
                    Incident.endpoint_id == x.id,
                    Incident.policy_id == p.id,
                    Incident.status.in_(["new", "assigned", "investigating", "waiting"]),
                    Incident.created_at >= cutoff,
                )
                .with_for_update()
            )
            if incident:
                incident.event_ids = incident.event_ids + [event_id]
                incident.updated_at = now()
            else:
                opened = now()
                incident = Incident(
                    number="INC-" + str(uuid4())[:8].upper(),
                    title=p.name,
                    endpoint_id=x.id,
                    policy_id=p.id,
                    severity=p.config["severity"],
                    event_ids=[event_id],
                    history=[
                        {
                            "at": opened,
                            "actor": "system",
                            "status": "new",
                            "comment": "Совпадение с правилом; требует проверки",
                        }
                    ],
                )
                db.add(incident)
                db.flush()
                db.add(
                    IncidentAction(
                        incident_id=incident.id,
                        at=opened,
                        actor="system",
                        status="new",
                        comment="Совпадение с правилом; требует проверки",
                    )
                )
                # Audit only registers; a warning for analysts is produced from Alert upward (spec 3.3).
                if p.config["mode"] != "audit":
                    notify_incident(db, incident)
                    warnings.append(
                        {
                            "number": incident.number,
                            "title": incident.title,
                            "severity": incident.severity,
                            "hostname": x.hostname,
                            "department": x.department,
                            "created_at": opened,
                        }
                    )
            open_incidents[p.id] = incident
            db.add(IncidentEvent(incident_id=incident.id, event_id=event_id))
        for p in matching:
            if p.config.get("notify_user"):
                notices.append(
                    {
                        "event_id": event_id,
                        "title": "University DLP",
                        "text": "Действие зафиксировано политикой безопасности «"
                        + p.name[:120]
                        + "». При вопросах обратитесь в службу информационной безопасности.",
                    }
                )
                break
        accepted.append(event_id)
    db.commit()
    # E-mail goes out only after the incident is durably stored; the mail server never delays intake.
    for warning in warnings:
        mail_notify(warning)
    return {"accepted": accepted, "duplicates": duplicates, "notices": notices[:5]}


class UpdateInput(BaseModel):
    version: str = Field(max_length=50)
    status: Literal["downloaded", "verified", "installed", "failed", "unsupported"]
    message: str = Field(default="", max_length=1000)


@app.post("/api/v1/agents/update-status")
def update_status(body: UpdateInput, x=Depends(agent), db=Depends(get_db)):
    x.update_state = body.model_dump() | {"at": now()}
    db.add(x)
    audit(db, "agent:" + x.id, "agent.update_status", body.version, body.model_dump())
    db.commit()
    return {"ok": True}


def event_json(e, ep):
    return {
        k: getattr(e, k)
        for k in (
            "id",
            "endpoint_id",
            "event_type",
            "occurred_at",
            "received_at",
            "username",
            "severity",
            "outcome",
            "details",
            "matches",
        )
    } | {"hostname": ep.hostname, "department": ep.department}


def event_query(q="", severity="", channel="", department="", endpoint_id="", since="", until=""):
    stmt = select(Event, Endpoint).join(Endpoint, Event.endpoint_id == Endpoint.id)
    if q:
        stmt = stmt.where(
            (Event.username.ilike("%" + q[:200] + "%"))
            | (Endpoint.hostname.ilike("%" + q[:200] + "%"))
            | (Event.event_type.ilike("%" + q[:200] + "%"))
        )
    if severity:
        stmt = stmt.where(Event.severity == severity)
    if channel:
        stmt = stmt.where(Event.event_type.like(channel[:20] + ".%"))
    if department:
        stmt = stmt.where(Endpoint.department == department)
    if endpoint_id:
        stmt = stmt.where(Event.endpoint_id == endpoint_id)
    if since:
        stmt = stmt.where(Event.occurred_at >= since)
    if until:
        stmt = stmt.where(Event.occurred_at <= until)
    return stmt.order_by(Event.occurred_at.desc())


@app.get("/api/v1/events")
def events(
    q: str = "",
    severity: str = "",
    channel: str = "",
    department: str = "",
    endpoint_id: str = "",
    since: str = "",
    until: str = "",
    offset: int = 0,
    limit: int = 100,
    u=Depends(permitted("read")),
    db=Depends(get_db),
):
    stmt = event_query(q, severity, channel, department, endpoint_id, since, until)
    total = db.scalar(select(func.count()).select_from(stmt.subquery()))
    return {
        "items": [
            event_json(e, ep) for e, ep in db.execute(stmt.offset(max(0, offset)).limit(min(max(limit, 1), 500)))
        ],
        "total": total,
    }


def incident_json(i, ep):
    return {
        k: getattr(i, k)
        for k in (
            "id",
            "number",
            "title",
            "endpoint_id",
            "policy_id",
            "severity",
            "status",
            "assignee",
            "created_at",
            "updated_at",
            "resolution",
            "event_ids",
            "history",
        )
    } | {"hostname": ep.hostname, "department": ep.department}


@app.get("/api/v1/incidents")
def incidents(q: str = "", severity: str = "", status: str = "", u=Depends(permitted("read")), db=Depends(get_db)):
    stmt = select(Incident, Endpoint).join(Endpoint, Incident.endpoint_id == Endpoint.id)
    if severity:
        stmt = stmt.where(Incident.severity == severity)
    if status:
        stmt = stmt.where(Incident.status == status)
    if q:
        stmt = stmt.where(Incident.title.ilike("%" + q[:200] + "%") | Incident.number.ilike("%" + q[:200] + "%"))
    return [incident_json(i, ep) for i, ep in db.execute(stmt.order_by(Incident.created_at.desc()).limit(500))]


@app.get("/api/v1/incidents/{incident_id}")
def incident_detail(incident_id: str, u=Depends(permitted("read")), db=Depends(get_db)):
    i = db.get(Incident, incident_id)
    if not i:
        raise HTTPException(404)
    ep = db.get(Endpoint, i.endpoint_id)
    return incident_json(i, ep) | {
        "events": [event_json(e, ep) for e in db.scalars(select(Event).where(Event.id.in_(i.event_ids)))]
    }


class ActionInput(BaseModel):
    status: Literal["new", "assigned", "investigating", "waiting", "confirmed", "false_positive", "closed"]
    comment: str = Field(min_length=1, max_length=5000)
    # Omitted fields keep the stored value; an explicit empty string clears it.
    resolution: str | None = Field(default=None, max_length=5000)
    assignee: str | None = Field(default=None, max_length=200)


@app.post("/api/v1/incidents/{incident_id}/actions")
def incident_action(incident_id: str, body: ActionInput, u=Depends(permitted("investigate")), db=Depends(get_db)):
    i = db.scalar(select(Incident).where(Incident.id == incident_id).with_for_update())
    if not i:
        raise HTTPException(404)
    assignee = i.assignee if body.assignee is None else body.assignee.strip()
    resolution = i.resolution if body.resolution is None else body.resolution.strip()
    if body.status == "closed" and not resolution:
        raise HTTPException(422, "Для закрытия требуется итог расследования")
    if body.status == "assigned" and not assignee:
        raise HTTPException(422, "Выберите ответственного")
    stamp = now()
    i.status, i.assignee, i.resolution, i.updated_at = body.status, assignee, resolution, stamp
    i.history = i.history + [
        {
            "at": stamp,
            "actor": u.name,
            "status": body.status,
            "comment": body.comment,
            "resolution": resolution,
            "assignee": assignee,
        }
    ]
    db.add(
        IncidentAction(
            incident_id=i.id,
            at=stamp,
            actor=u.name,
            status=body.status,
            comment=body.comment,
            resolution=resolution,
            assignee=assignee,
        )
    )
    audit(db, u.username, "incident.action", i.id, body.model_dump())
    db.commit()
    return incident_json(i, db.get(Endpoint, i.endpoint_id))


@app.get("/api/v1/audit-log")
def audit_log(q: str = "", u=Depends(permitted("audit")), db=Depends(get_db)):
    stmt = select(Audit)
    if q:
        stmt = stmt.where(Audit.actor.ilike("%" + q[:200] + "%") | Audit.action.ilike("%" + q[:200] + "%"))
    return [
        {k: getattr(a, k) for k in ("id", "created_at", "actor", "action", "target", "details")}
        for a in db.scalars(stmt.order_by(Audit.created_at.desc()).limit(500))
    ]


@app.get("/api/v1/reports/summary")
def summary(days: int = 7, u=Depends(permitted("reports")), db=Depends(get_db)):
    # Aggregated in the database: the dashboard polls this every minute, so events are never loaded as objects.
    days = min(max(days, 1), 90)
    clock = datetime.now(timezone.utc)
    cutoff = (clock - timedelta(days=days)).isoformat()
    permissions = effective(db, u)[1]
    scope = department_scope(db, u)

    def scoped(stmt):
        return stmt if scope is None else stmt.where(Endpoint.department == scope)

    def event_rows(*columns):
        return scoped(
            select(*columns)
            .select_from(Event)
            .join(Endpoint, Event.endpoint_id == Endpoint.id)
            .where(Event.occurred_at >= cutoff)
        )

    def incident_rows(*columns):
        return scoped(select(*columns).select_from(Incident).join(Endpoint, Incident.endpoint_id == Endpoint.id))

    eps = list(db.scalars(scoped(select(Endpoint))))
    offline_seconds = monitor_configuration(db)["offline_seconds"]
    states = [endpoint_json(e, offline_seconds)["status"] for e in eps]
    target = target_version(db)
    day = func.substr(
        Event.occurred_at, literal_column("1"), literal_column("10")
    )  # inline literals: identical text in SELECT and GROUP BY
    events_by_day = {row[0]: row[1] for row in db.execute(event_rows(day, func.count()).group_by(day))}
    events_by_type = {
        row[0]: row[1] for row in db.execute(event_rows(Event.event_type, func.count()).group_by(Event.event_type))
    }
    events_by_department = {
        row[0]: row[1]
        for row in db.execute(event_rows(Endpoint.department, func.count()).group_by(Endpoint.department))
    }
    recent = list(
        db.execute(
            incident_rows(Incident.severity, Incident.created_at, Endpoint.department).where(
                Incident.created_at >= cutoff
            )
        )
    )
    open_incidents = db.scalar(incident_rows(func.count()).where(Incident.status.not_in(["closed", "false_positive"])))
    severity = {s: sum(row[0] == s for row in recent) for s in ("critical", "high", "medium", "low")}
    trend = []
    for j in range(days - 1, -1, -1):
        date = (clock - timedelta(days=j)).strftime("%Y-%m-%d")
        trend.append(
            {
                "date": date,
                "events": events_by_day.get(date, 0),
                "incidents": sum(row[1].startswith(date) for row in recent),
            }
        )
    policies = []
    if scope is None:
        hits = defaultdict(int)
        # Only events that matched a rule are read, and only their match list.
        for (matched,) in db.execute(
            event_rows(Event.matches).where(cast(Event.matches, String) != "[]").execution_options(yield_per=2000)
        ):
            for policy_id in {m.get("id") for m in matched or [] if isinstance(m, dict)}:
                hits[policy_id] += 1
        policies = sorted(
            ({"id": p.id, "name": p.name, "matches": hits.get(p.id, 0)} for p in db.scalars(select(Policy))),
            key=lambda row: -row["matches"],
        )
    admin_actions = []
    if "audit" in permissions:
        admin_actions = [
            {k: getattr(a, k) for k in ("created_at", "actor", "action", "target")}
            for a in db.scalars(
                select(Audit)
                .where(
                    Audit.actor.not_in(SERVICE_ACTORS), Audit.actor.not_like("agent:%"), Audit.action.not_like("auth.%")
                )
                .order_by(Audit.created_at.desc())
                .limit(8)
            )
        ]
    return {
        "days": days,
        "endpoints": len(eps),
        "active": states.count("active"),
        "offline": states.count("offline"),
        "attention": states.count("attention"),
        "disabled": states.count("disabled"),
        "unregistered": states.count("unregistered"),
        "outdated": sum(e.registered and version_tuple(e.agent_version) < version_tuple(target) for e in eps),
        "agent_target_version": target,
        "events": sum(events_by_day.values()),
        "incidents": len(recent),
        "open_incidents": open_incidents,
        "severity": severity,
        "trend": trend,
        "channels": {
            s: sum(count for kind, count in events_by_type.items() if kind.startswith(s + "."))
            for s in ("usb", "file", "web", "email", "print")
        },
        "departments": [
            {"name": d, "events": events_by_department.get(d, 0), "incidents": sum(row[2] == d for row in recent)}
            for d in sorted({e.department for e in eps})
        ],
        "policies": policies,
        "admin_actions": admin_actions,
        "limitations": [
            "USB Block: требует локального включения и протокола физического испытания",
            "Почта, веб, печать: журнальные адаптеры, без перехвата передачи",
            "Обновления: ECDSA и Authenticode, ключи организации требуются для установки",
        ],
    }


@app.get("/api/v1/reports/events.csv")
def export_events(
    q: str = "",
    severity: str = "",
    channel: str = "",
    department: str = "",
    endpoint_id: str = "",
    since: str = "",
    until: str = "",
    u=Depends(permitted("export")),
    db=Depends(get_db),
):
    rows = db.execute(event_query(q, severity, channel, department, endpoint_id, since, until).limit(10000)).all()
    output = io.StringIO()
    writer = csv.writer(output)
    writer.writerow(
        ["ID", "Время UTC", "Компьютер", "Подразделение", "Пользователь", "Событие", "Критичность", "Результат"]
    )

    def safe(value):
        s = str(value)
        return "'" + s if s.lstrip().startswith(("=", "+", "-", "@", "\t", "\r")) else s

    for e, ep in rows:
        writer.writerow(
            [
                safe(v)
                for v in (
                    e.id,
                    e.occurred_at,
                    ep.hostname,
                    ep.department,
                    e.username,
                    e.event_type,
                    e.severity,
                    e.outcome,
                )
            ]
        )
    audit(db, u.username, "report.exported", "events.csv", {"rows": len(rows)})
    db.commit()
    return Response(
        "\ufeff" + output.getvalue(),
        media_type="text/csv; charset=utf-8",
        headers={"Content-Disposition": 'attachment; filename="events.csv"'},
    )


@app.get("/api/v1/health")
def health(db=Depends(get_db)):
    db.execute(text("SELECT 1"))
    return {"status": "ok", "version": APP_VERSION}


@app.post("/api/v1/inspection")
async def inspect_document(file: UploadFile, u=Depends(permitted("policies")), db=Depends(get_db)):
    data = await file.read(1024 * 1024 + 1)
    filename = (file.filename or "")[:200]
    if len(data) > 1024 * 1024:
        return {"status": "not_inspected", "reason": "Лимит 1 MiB", "matches": []}
    payload = {"filename": filename, "data": base64.b64encode(data).decode()}
    import asyncio

    def parse():
        try:
            clean_env = {
                k: v
                for k, v in os.environ.items()
                if k.upper() in {"PATH", "SYSTEMROOT", "WINDIR", "TEMP", "TMP", "LANG"}
            }
            clean_env["PYTHONIOENCODING"] = "utf-8"
            result = subprocess.run(
                [sys.executable, str(Path(__file__).with_name("inspection_worker.py"))],
                input=__import__("json").dumps(payload),
                text=True,
                capture_output=True,
                timeout=10,
                encoding="utf-8",
                env=clean_env,
            )
            return __import__("json").loads(result.stdout)
        except subprocess.TimeoutExpired, ValueError:
            return {"status": "not_inspected", "reason": "Лимит времени или ошибка парсера"}

    result = await asyncio.to_thread(parse)
    matches = []
    if result["status"] == "inspected":
        for p in active_policies(db):
            evaluated = evaluate(p.config, "file.inspected", {"filename": filename, "text": result.get("text", "")})
            if evaluated.get("evaluation_status") == "timeout":
                result["status"] = "not_inspected"
                result["reason"] = "Лимит времени правила: " + p.name
            if evaluated["matched"]:
                matches.append({"id": p.id, "name": p.name, "severity": p.config["severity"]})
    audit(db, u.username, "content.inspected", filename, {"status": result["status"], "matches": len(matches)})
    db.commit()
    # Uploaded document and extracted text are never persisted or returned.
    return {k: v for k, v in result.items() if k != "text"} | {
        "matches": matches,
        "note": "Содержимое не сохраняется. Сканированные PDF без OCR могут не содержать извлекаемого текста.",
    }


@app.get("/api/v1/metrics")
def metrics(u=Depends(permitted("audit")), db=Depends(get_db)):
    return Response(
        "\n".join(
            f"dlp_{name} {db.scalar(select(func.count()).select_from(model))}"
            for name, model in [("endpoints_total", Endpoint), ("events_total", Event), ("incidents_total", Incident)]
        )
        + "\n",
        media_type="text/plain",
    )


from .enterprise import install as install_enterprise

install_enterprise(app, sys.modules[__name__])
from .operations_api import install as install_operations

install_operations(app, sys.modules[__name__])
from .registry_api import install as install_registry

install_registry(app, sys.modules[__name__])
from .reports_api import install as install_reports

install_reports(app, sys.modules[__name__])

frontend = Path(__file__).resolve().parents[2] / "frontend" / "dist"
if frontend.exists():
    app.mount("/", StaticFiles(directory=frontend, html=True), name="frontend")
