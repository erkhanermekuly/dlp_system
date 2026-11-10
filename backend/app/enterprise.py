import base64
import hashlib
import json
import os
import secrets
import time
from datetime import datetime, timezone, timedelta
from pathlib import Path
from typing import Literal
from urllib.parse import quote

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from fastapi import Depends, HTTPException, Request, Response, UploadFile, Form
from pydantic import BaseModel, Field, AwareDatetime
from sqlalchemy import select, delete, func

from .database import (
    Session,
    User,
    LoginSession,
    UserSecurity,
    TrustedDevice,
    Approval,
    Evidence,
    Notification,
    NotificationRead,
    Integration,
    Endpoint,
    Incident,
    Event,
    Setting,
    Enrollment,
    AgentRelease,
    EnforcementTest,
    PolicyReview,
    PolicyVersion,
    Policy,
    AuditSeal,
    OperationalAlert,
    BackupRun,
    IncidentEvent,
    now,
)
from .registry import ensure_department, ensure_group, note_version, target_version
from .notifier import status as mail_status
from .classification import CATALOG
from .watchdog import configuration as monitor_configuration
from .platform import audit_integrity, evidence_cipher, canonical


class PasswordChange(BaseModel):
    current_password: str = Field(max_length=200)
    new_password: str = Field(min_length=14, max_length=200)


class PasswordReset(BaseModel):
    new_password: str = Field(min_length=14, max_length=200)


class VerifyPassword(BaseModel):
    current_password: str = Field(max_length=200)


class USBInput(BaseModel):
    serial: str = Field(min_length=2, max_length=200, pattern=r"^[a-zA-Z0-9._&\\/-]+$")
    name: str = Field(min_length=2, max_length=200)
    department: str = Field(default="", max_length=200)
    group: str = Field(default="", max_length=200)
    expires_at: AwareDatetime
    reason: str = Field(min_length=5, max_length=2000)


class ApprovalInput(BaseModel):
    serial: str = Field(min_length=2, max_length=200, pattern=r"^[a-zA-Z0-9._&\\/-]+$")
    department: str = Field(default="", max_length=200)
    reason: str = Field(min_length=5, max_length=2000)
    expires_at: AwareDatetime


class DecisionInput(BaseModel):
    decision: Literal["approved", "rejected"]
    comment: str = Field(min_length=5, max_length=2000)


class ToggleInput(BaseModel):
    enabled: bool


class HoldInput(BaseModel):
    legal_hold: bool
    reason: str = Field(min_length=5, max_length=1000)


class IntegrationInput(BaseModel):
    name: str = Field(min_length=3, max_length=200)
    channel: Literal["email", "web", "print"]
    endpoint_ids: list[str] = Field(min_length=1, max_length=500)


class RetentionInput(BaseModel):
    events_days: int = Field(default=90, ge=1, le=3650)
    evidence_days: int = Field(default=30, ge=1, le=3650)
    notifications_days: int = Field(default=90, ge=1, le=3650)


class PurgeInput(BaseModel):
    confirmation: Literal["DELETE_EXPIRED_DATA"]


class EnforcementInput(BaseModel):
    endpoint_id: str
    evidence_id: str
    expires_at: AwareDatetime
    notes: str = Field(min_length=30, max_length=5000)
    confirmation: Literal["PHYSICAL_WRITE_DENIED_AND_ROLLBACK_TESTED"]
    # Which Windows mechanism the physical test covered; a protocol admits only that mechanism to Block.
    mechanism: Literal["windows.removable_storage.deny_write", "windows.removable_storage.deny_all"] = (
        "windows.removable_storage.deny_write"
    )


class ReviewInput(BaseModel):
    version: int = Field(ge=1)
    comment: str = Field(min_length=10, max_length=2000)


def obj(x, fields):
    return {k: getattr(x, k) for k in fields.split()}


def future(value):
    if not datetime.now(timezone.utc) < value <= datetime.now(timezone.utc) + timedelta(days=366):
        raise HTTPException(422, "Срок должен быть в будущем, не более одного года")
    return value.astimezone(timezone.utc).isoformat()


def retention_filters(db):
    """Row filters of expired data. Expressed in SQL so any volume is counted and deleted without ID lists."""
    setting = db.get(Setting, "retention")
    config = RetentionInput().model_dump() | (setting.value if setting else {})
    cutoff = lambda days: (datetime.now(timezone.utc) - timedelta(days=days)).isoformat()
    # Events linked to an incident stay as long as the investigation record exists.
    events = (Event.received_at < cutoff(config["events_days"])) & ~select(IncidentEvent.event_id).where(
        IncidentEvent.event_id == Event.id
    ).exists()
    evidence = (
        (Evidence.created_at < cutoff(config["evidence_days"]))
        & (Evidence.legal_hold == False)
        & Evidence.incident_id.in_(select(Incident.id).where(Incident.status.in_(["closed", "false_positive"])))
        & Evidence.id.not_in(select(EnforcementTest.evidence_id))
    )
    notifications = Notification.created_at < cutoff(config["notifications_days"])
    return config, {
        "events": (Event, events),
        "evidence": (Evidence, evidence),
        "notifications": (Notification, notifications),
    }


def retention_plan(db):
    config, filters = retention_filters(db)
    return config, {
        name: db.scalar(select(func.count()).select_from(model).where(condition))
        for name, (model, condition) in filters.items()
    }


def retention_purge_expired(db):
    """Delete expired rows and return how many of each kind were removed."""
    _, filters = retention_filters(db)
    counts = {
        name: db.scalar(select(func.count()).select_from(model).where(condition))
        for name, (model, condition) in filters.items()
    }
    db.execute(
        delete(NotificationRead).where(
            NotificationRead.notification_id.in_(select(Notification.id).where(filters["notifications"][1]))
        )
    )
    for name in ("notifications", "evidence", "events"):
        model, condition = filters[name]
        db.execute(delete(model).where(condition).execution_options(synchronize_session=False))
    db.execute(
        delete(LoginSession).where(
            (LoginSession.last_seen < int(time.time()) - 1800) | (LoginSession.created < int(time.time()) - 28800)
        )
    )
    db.execute(delete(Enrollment).where(Enrollment.expires < int(time.time())))
    return counts


def install(app, m):
    dbdep = m.get_db
    current = m.current
    permission = m.permitted

    @app.get("/api/v1/classifiers")
    def classifiers(u=Depends(permission("read"))):
        return CATALOG

    @app.post("/api/v1/policies/{policy_id}/review")
    def review_policy(policy_id: str, body: ReviewInput, u=Depends(permission("publish")), db=Depends(dbdep)):
        p = db.get(Policy, policy_id)
        version = db.scalar(
            select(PolicyVersion).where(PolicyVersion.policy_id == policy_id, PolicyVersion.version == body.version)
        )
        if not p or not version:
            raise HTTPException(404)
        if body.version != p.version:
            raise HTTPException(409, "Проверьте актуальную версию")
        if version.author == u.username:
            raise HTTPException(409, "Автор не может согласовать собственное изменение")
        db.add(PolicyReview(policy_id=p.id, version=p.version, reviewer=u.username, comment=body.comment))
        m.audit(db, u.username, "policy.reviewed", p.id, body.model_dump())
        db.commit()
        return {"ok": True}

    @app.get("/api/v1/enforcement-tests")
    def enforcement_tests(u=Depends(permission("read")), db=Depends(dbdep)):
        return [
            obj(t, "id endpoint_id mechanism os agent_version tested_at expires_at tester evidence_id notes")
            for t in db.scalars(select(EnforcementTest).order_by(EnforcementTest.tested_at.desc()).limit(500))
        ]

    @app.post("/api/v1/enforcement-tests", status_code=201)
    def certify_enforcement(body: EnforcementInput, u=Depends(permission("settings")), db=Depends(dbdep)):
        endpoint = db.get(Endpoint, body.endpoint_id)
        evidence = db.get(Evidence, body.evidence_id)
        if not endpoint or not endpoint.enabled or not evidence:
            raise HTTPException(422, "Требуются активное устройство и сохранённый протокол испытания")
        if not endpoint.os or "usb.policy" not in endpoint.capabilities:
            raise HTTPException(422, "Агент должен сообщить ОС и локально включённую возможность usb.policy")
        incident = db.get(Incident, evidence.incident_id)
        if not incident or incident.endpoint_id != endpoint.id:
            raise HTTPException(422, "Протокол должен относиться к этому устройству")
        expiry = future(body.expires_at)
        if body.expires_at > datetime.now(timezone.utc) + timedelta(days=30):
            raise HTTPException(422, "Срок испытания не более 30 дней")
        evidence.legal_hold = True
        t = EnforcementTest(
            endpoint_id=endpoint.id,
            mechanism=body.mechanism,
            os=endpoint.os,
            agent_version=endpoint.agent_version,
            expires_at=expiry,
            tester=u.username,
            evidence_id=evidence.id,
            notes=body.notes,
        )
        db.add(t)
        db.flush()
        m.audit(
            db,
            u.username,
            "enforcement.test_attested",
            t.id,
            {
                "endpoint_id": endpoint.id,
                "evidence_id": evidence.id,
                "mechanism": body.mechanism,
                "confirmation": body.confirmation,
            },
        )
        db.commit()
        return {
            "id": t.id,
            "note": "Протокол подтверждён ответственным администратором; сервер не выполнял физическое испытание самостоятельно.",
        }

    @app.get("/api/v1/auth/security")
    def security(u=Depends(current), db=Depends(dbdep)):
        s = db.get(UserSecurity, u.id)
        return {
            "must_change_password": bool(s and s.must_change_password),
            "recovery_codes_remaining": len(s.recovery_hashes) if s else 0,
        }

    @app.post("/api/v1/auth/password")
    def change_password(body: PasswordChange, u=Depends(current), db=Depends(dbdep)):
        if not m.PASSWORD.verify(body.current_password, u.password):
            raise HTTPException(400, "Текущий пароль неверен")
        if body.current_password == body.new_password:
            raise HTTPException(422, "Новый пароль должен отличаться")
        u.password = m.PASSWORD.hash(body.new_password)
        db.add(u)
        sec = db.get(UserSecurity, u.id)
        if sec:
            sec.must_change_password = False
        db.execute(delete(LoginSession).where(LoginSession.user_id == u.id))
        m.audit(db, u.username, "auth.password_changed")
        db.commit()
        return {"ok": True, "reauthenticate": True}

    @app.post("/api/v1/users/{user_id}/reset-password")
    def reset_password(user_id: str, body: PasswordReset, u=Depends(permission("users")), db=Depends(dbdep)):
        x = db.get(User, user_id)
        if not x:
            raise HTTPException(404)
        if x.id == u.id:
            raise HTTPException(409, "Используйте смену собственного пароля")
        x.password = m.PASSWORD.hash(body.new_password)
        x.failures, x.locked_until = 0, 0
        sec = db.get(UserSecurity, x.id)
        if not sec:
            sec = UserSecurity(user_id=x.id)
            db.add(sec)
        sec.must_change_password = True
        db.execute(delete(LoginSession).where(LoginSession.user_id == x.id))
        m.audit(db, u.username, "user.password_reset", x.id)
        db.commit()
        return {"ok": True, "must_change_password": True}

    @app.post("/api/v1/auth/recovery-codes")
    def recovery_codes(body: VerifyPassword, u=Depends(current), db=Depends(dbdep)):
        if not m.mfa_available() and not u.mfa_enabled:
            raise HTTPException(409, "Двухфакторная аутентификация выключена на этом сервере")
        if not u.mfa_enabled or not m.PASSWORD.verify(body.current_password, u.password):
            raise HTTPException(403, "Требуется действующий пароль и настроенная MFA")
        codes = [secrets.token_hex(8) for _ in range(8)]
        sec = db.get(UserSecurity, u.id)
        if not sec:
            sec = UserSecurity(user_id=u.id)
            db.add(sec)
        sec.recovery_hashes = [m.digest(c) for c in codes]
        m.audit(db, u.username, "auth.recovery_codes_regenerated")
        db.commit()
        return {"codes": codes, "note": "Показываются один раз. Каждый код заменяет TOTP при одном входе."}

    @app.get("/api/v1/auth/sessions")
    def sessions(request: Request, u=Depends(current), db=Depends(dbdep)):
        active = m.digest(request.cookies.get("dlp_session", ""))
        return [
            {"id": s.token_hash, "created": s.created, "last_seen": s.last_seen, "current": s.token_hash == active}
            for s in db.scalars(
                select(LoginSession).where(
                    LoginSession.user_id == u.id, LoginSession.last_seen > int(time.time()) - 1800
                )
            )
        ]

    @app.delete("/api/v1/auth/sessions/{session_id}")
    def revoke_session(session_id: str, u=Depends(current), db=Depends(dbdep)):
        s = db.get(LoginSession, session_id)
        if not s or s.user_id != u.id:
            raise HTTPException(404)
        db.delete(s)
        m.audit(db, u.username, "auth.session_revoked")
        db.commit()
        return {"ok": True}

    @app.get("/api/v1/trusted-devices")
    def devices(u=Depends(permission("read")), db=Depends(dbdep)):
        return [
            obj(d, "id serial name department group expires_at approved_by reason enabled")
            | {"expired": d.expires_at <= now()}
            for d in db.scalars(select(TrustedDevice))
        ]

    @app.post("/api/v1/trusted-devices", status_code=201)
    def trust(body: USBInput, u=Depends(permission("devices")), db=Depends(dbdep)):
        expiry = future(body.expires_at)
        d = db.scalar(select(TrustedDevice).where(TrustedDevice.serial == body.serial))
        if not d:
            d = TrustedDevice(serial=body.serial)
            db.add(d)
        d.name, d.department, d.group, d.expires_at, d.reason, d.approved_by, d.enabled = (
            body.name,
            body.department.strip(),
            body.group.strip(),
            expiry,
            body.reason,
            u.username,
            True,
        )
        ensure_department(db, d.department)
        ensure_group(db, d.group)
        m.audit(
            db,
            u.username,
            "usb.trust_granted",
            body.serial,
            {"expires_at": expiry, "reason": body.reason, "department": d.department, "group": d.group},
        )
        db.commit()
        return obj(d, "id serial name department group expires_at enabled")

    @app.patch("/api/v1/trusted-devices/{device_id}")
    def revoke_trust(device_id: str, body: ToggleInput, u=Depends(permission("devices")), db=Depends(dbdep)):
        d = db.get(TrustedDevice, device_id)
        if not d:
            raise HTTPException(404)
        d.enabled = body.enabled
        m.audit(db, u.username, "usb.trust_changed", d.serial, {"enabled": body.enabled})
        db.commit()
        return {"ok": True}

    @app.get("/api/v1/approvals")
    def approvals(u=Depends(permission("read")), db=Depends(dbdep)):
        return [
            obj(x, "id serial department reason requester status created_at expires_at decision")
            for x in db.scalars(select(Approval).order_by(Approval.created_at.desc()).limit(500))
        ]

    @app.post("/api/v1/approvals", status_code=201)
    def request_approval(body: ApprovalInput, u=Depends(permission("read")), db=Depends(dbdep)):
        x = Approval(
            **body.model_dump(exclude={"expires_at"}), expires_at=future(body.expires_at), requester=u.username
        )
        db.add(x)
        db.flush()
        m.audit(db, u.username, "approval.requested", x.id)
        db.commit()
        return {"id": x.id}

    @app.post("/api/v1/approvals/{approval_id}/decision")
    def decide(approval_id: str, body: DecisionInput, u=Depends(permission("devices")), db=Depends(dbdep)):
        x = db.scalar(select(Approval).where(Approval.id == approval_id).with_for_update())
        if not x:
            raise HTTPException(404)
        if x.status != "pending" or x.expires_at <= now():
            raise HTTPException(409, "Запрос уже обработан или истёк")
        if x.requester == u.username:
            raise HTTPException(409, "Согласующий должен отличаться от заявителя")
        x.status = body.decision
        x.decision = {"by": u.username, "at": now(), "comment": body.comment}
        if body.decision == "approved":
            d = db.scalar(select(TrustedDevice).where(TrustedDevice.serial == x.serial))
            if not d:
                d = TrustedDevice(serial=x.serial)
                db.add(d)
            d.name, d.department, d.expires_at, d.approved_by, d.reason, d.enabled = (
                x.serial,
                x.department,
                x.expires_at,
                u.username,
                x.reason,
                True,
            )
        m.audit(db, u.username, "approval." + body.decision, x.id, {"comment": body.comment})
        db.commit()
        return {
            "ok": True,
            "note": "Разрешение доверия не отменяет внешние запреты Windows и не выполняет системные команды.",
        }

    @app.get("/api/v1/notifications")
    def notifications(u=Depends(permission("read")), db=Depends(dbdep)):
        read = set(db.scalars(select(NotificationRead.notification_id).where(NotificationRead.user_id == u.id)))
        return [
            obj(n, "id incident_id title severity created_at") | {"read": n.id in read}
            for n in db.scalars(select(Notification).order_by(Notification.created_at.desc()).limit(100))
        ]

    @app.post("/api/v1/notifications/{notification_id}/read")
    def mark_read(notification_id: str, u=Depends(permission("read")), db=Depends(dbdep)):
        if not db.get(Notification, notification_id):
            raise HTTPException(404)
        if not db.get(NotificationRead, (u.id, notification_id)):
            db.add(NotificationRead(user_id=u.id, notification_id=notification_id))
            db.commit()
        return {"ok": True}

    @app.get("/api/v1/incidents/{incident_id}/evidence")
    def evidence_list(incident_id: str, u=Depends(permission("evidence")), db=Depends(dbdep)):
        if not db.get(Incident, incident_id):
            raise HTTPException(404)
        return [
            obj(e, "id filename sha256 size created_at author legal_hold")
            for e in db.scalars(select(Evidence).where(Evidence.incident_id == incident_id))
        ]

    @app.post("/api/v1/incidents/{incident_id}/evidence", status_code=201)
    async def evidence_upload(incident_id: str, file: UploadFile, u=Depends(permission("evidence")), db=Depends(dbdep)):
        if not db.get(Incident, incident_id):
            raise HTTPException(404)
        data = await file.read(1024 * 1024 + 1)
        if not data or len(data) > 1024 * 1024:
            raise HTTPException(413, "Размер доказательства: 1 байт–1 MiB")
        name = Path((file.filename or "evidence").replace("\\", "/")).name[:200]
        e = Evidence(
            incident_id=incident_id,
            filename=name,
            sha256=hashlib.sha256(data).hexdigest(),
            size=len(data),
            encrypted=evidence_cipher().encrypt(data),
            author=u.username,
        )
        db.add(e)
        db.flush()
        m.audit(db, u.username, "evidence.added", e.id, {"incident_id": incident_id, "sha256": e.sha256})
        db.commit()
        return obj(e, "id filename sha256 size")

    @app.get("/api/v1/evidence/{evidence_id}/download")
    def evidence_download(evidence_id: str, u=Depends(permission("evidence")), db=Depends(dbdep)):
        e = db.get(Evidence, evidence_id)
        if not e:
            raise HTTPException(404)
        try:
            data = evidence_cipher().decrypt(e.encrypted)
        except Exception:
            raise HTTPException(409, "Ошибка целостности или недоступен ключ доказательств")
        if hashlib.sha256(data).hexdigest() != e.sha256:
            raise HTTPException(409, "Контрольная сумма не совпадает")
        m.audit(db, u.username, "evidence.downloaded", e.id)
        db.commit()
        return Response(
            data,
            media_type="application/octet-stream",
            headers={
                "Content-Disposition": "attachment; filename*=UTF-8''" + quote(e.filename),
                "X-Content-SHA256": e.sha256,
            },
        )

    @app.patch("/api/v1/evidence/{evidence_id}/hold")
    def evidence_hold(evidence_id: str, body: HoldInput, u=Depends(permission("evidence")), db=Depends(dbdep)):
        e = db.get(Evidence, evidence_id)
        if not e:
            raise HTTPException(404)
        if not body.legal_hold and db.scalar(
            select(EnforcementTest).where(EnforcementTest.evidence_id == e.id).limit(1)
        ):
            raise HTTPException(409, "Протокол испытания является основанием допуска к блокировке и должен сохраняться")
        e.legal_hold = body.legal_hold
        m.audit(db, u.username, "evidence.hold_changed", e.id, body.model_dump())
        db.commit()
        return {"ok": True}

    @app.get("/api/v1/integrations")
    def integrations(u=Depends(permission("integrations")), db=Depends(dbdep)):
        return [obj(x, "id name channel endpoint_ids enabled created_at") for x in db.scalars(select(Integration))]

    @app.post("/api/v1/integrations", status_code=201)
    def integration_create(body: IntegrationInput, u=Depends(permission("integrations")), db=Depends(dbdep)):
        if any(not db.get(Endpoint, eid) for eid in body.endpoint_ids):
            raise HTTPException(422, "Неизвестное устройство в области интеграции")
        token = secrets.token_urlsafe(48)
        x = Integration(**body.model_dump(), token_hash=m.digest(token))
        db.add(x)
        db.flush()
        m.audit(db, u.username, "integration.created", x.id)
        db.commit()
        return {"id": x.id, "token": token, "note": "Скопируйте сейчас: сервер хранит только хеш."}

    @app.patch("/api/v1/integrations/{integration_id}")
    def integration_toggle(
        integration_id: str, body: ToggleInput, u=Depends(permission("integrations")), db=Depends(dbdep)
    ):
        x = db.get(Integration, integration_id)
        if not x:
            raise HTTPException(404)
        x.enabled = body.enabled
        m.audit(db, u.username, "integration.changed", x.id, body.model_dump())
        db.commit()
        return {"ok": True}

    @app.post("/api/v1/integrations/{integration_id}/events/{endpoint_id}")
    async def integration_events(integration_id: str, endpoint_id: str, request: Request, db=Depends(dbdep)):
        x = db.get(Integration, integration_id)
        token = request.headers.get("authorization", "").removeprefix("Bearer ")
        if not x or not x.enabled or not secrets.compare_digest(x.token_hash, m.digest(token)):
            raise HTTPException(401)
        if endpoint_id not in x.endpoint_ids:
            raise HTTPException(403)
        endpoint = db.get(Endpoint, endpoint_id)
        if not endpoint or not endpoint.enabled:
            raise HTTPException(403)
        try:
            body = m.BatchInput.model_validate(await request.json())
        except ValueError:
            raise HTTPException(422, "Некорректный пакет событий")
        if any(e.event_type.split(".")[0] != x.channel for e in body.events):
            raise HTTPException(403, "Канал не разрешён этой интеграции")
        for e in body.events:
            e.details["source_integration"] = x.id
        return m.ingest(body, endpoint, db)

    @app.get("/api/v1/settings/retention")
    def retention(u=Depends(permission("settings")), db=Depends(dbdep)):
        config, plan = retention_plan(db)
        return config | {
            "eligible": plan,
            "protected": "Связанные с инцидентами события и доказательства на legal hold не удаляются. Аудит не удаляется.",
        }

    @app.put("/api/v1/settings/retention")
    def retention_set(body: RetentionInput, u=Depends(permission("settings")), db=Depends(dbdep)):
        x = db.get(Setting, "retention")
        if not x:
            x = Setting(key="retention", value=body.model_dump())
            db.add(x)
        else:
            x.value = body.model_dump()
        m.audit(db, u.username, "retention.updated", "", body.model_dump())
        db.commit()
        return {"ok": True}

    @app.post("/api/v1/settings/retention/purge")
    def retention_purge(body: PurgeInput, u=Depends(permission("settings")), db=Depends(dbdep)):
        counts = retention_purge_expired(db)
        m.audit(db, u.username, "retention.purged", "", counts)
        db.commit()
        return counts

    @app.get("/api/v1/audit-integrity")
    def integrity(u=Depends(permission("audit")), db=Depends(dbdep)):
        return audit_integrity(db)

    @app.post("/api/v1/audit-integrity/verify-checkpoint")
    def verify_checkpoint(checkpoint: dict, u=Depends(permission("audit")), db=Depends(dbdep)):
        import hmac
        from .platform import secret_key

        payload = dict(checkpoint.get("checkpoint", checkpoint))
        signature = payload.pop("checkpoint_hmac", "")
        expected = hmac.new(secret_key("DLP_AUDIT_KEY", "audit.key"), canonical(payload), hashlib.sha256).hexdigest()
        if not hmac.compare_digest(expected.encode(), str(signature).encode()):
            raise HTTPException(422, "Контрольная точка повреждена или подписана другим ключом")
        seal = db.get(AuditSeal, payload.get("sequence"))
        intact = audit_integrity(db)
        return {
            "valid": bool(intact["valid"] and seal and seal.signature == payload.get("signature")),
            "current_integrity": intact,
            "checkpoint_sequence": payload.get("sequence"),
        }

    @app.get("/api/v1/operations/status")
    def operations(u=Depends(permission("settings")), db=Depends(dbdep)):
        return {
            "version": app.version,
            "database": db.bind.dialect.name,
            "mfa_required": m.MFA_REQUIRED,
            "mfa_mode": m.MFA_MODE,
            "secure_cookies": m.COOKIE_SECURE,
            "audit": audit_integrity(db),
            "unverified_enforcement": True,
            "agent_target_version": target_version(db),
            "mail": mail_status(),
            "counts": {
                name: db.scalar(select(func.count()).select_from(cls))
                for name, cls in [
                    ("endpoints", Endpoint),
                    ("events", Event),
                    ("incidents", Incident),
                    ("evidence", Evidence),
                ]
            },
        }

    @app.get("/api/v1/metrics/prometheus")
    def service_metrics(request: Request, db=Depends(dbdep)):
        expected = os.getenv("DLP_METRICS_TOKEN", "")
        if not expected and os.getenv("DLP_METRICS_TOKEN_FILE"):
            expected = Path(os.environ["DLP_METRICS_TOKEN_FILE"]).read_text().strip()
        actual = request.headers.get("authorization", "").removeprefix("Bearer ")
        if not expected or not secrets.compare_digest(expected.encode(), actual.encode()):
            raise HTTPException(401)
        lines = [
            f"dlp_{name} {db.scalar(select(func.count()).select_from(cls))}"
            for name, cls in [("endpoints_total", Endpoint), ("events_total", Event), ("incidents_total", Incident)]
        ]
        offline = (
            datetime.now(timezone.utc) - timedelta(seconds=monitor_configuration(db)["offline_seconds"])
        ).isoformat()
        lines.append(
            f"dlp_endpoints_offline {db.scalar(select(func.count()).select_from(Endpoint).where(Endpoint.enabled==True,Endpoint.last_seen<offline))}"
        )
        for severity, status, count in db.execute(
            select(OperationalAlert.severity, OperationalAlert.status, func.count()).group_by(
                OperationalAlert.severity, OperationalAlert.status
            )
        ):
            lines.append(f'dlp_operational_alerts{{severity="{severity}",status="{status}"}} {count}')
        monitor = db.get(Setting, "monitor_last_run")
        checked = datetime.fromisoformat(monitor.value["checked_at"]).timestamp() if monitor else 0
        lines.append(f"dlp_monitor_last_success_timestamp_seconds {checked}")
        for kind in ("backup", "restore"):
            last = db.scalar(
                select(BackupRun)
                .where(BackupRun.kind == kind, BackupRun.status == "succeeded")
                .order_by(BackupRun.occurred_at.desc())
                .limit(1)
            )
            lines.append(
                f"dlp_{kind}_last_success_timestamp_seconds {datetime.fromisoformat(last.occurred_at).timestamp() if last else 0}"
            )
        return Response("\n".join(lines) + "\n", media_type="text/plain")

    @app.get("/api/v1/agent-releases")
    def releases(u=Depends(permission("updates")), db=Depends(dbdep)):
        return [obj(r, "id version sha256 manifest signature enabled") for r in db.scalars(select(AgentRelease))]

    @app.post("/api/v1/agent-releases", status_code=201)
    async def release_upload(
        file: UploadFile,
        manifest: str = Form(...),
        signature: str = Form(...),
        u=Depends(permission("updates")),
        db=Depends(dbdep),
    ):
        public = os.getenv("DLP_RELEASE_PUBLIC_KEY", "")
        if not public:
            raise HTTPException(409, "Настройте доверенный DLP_RELEASE_PUBLIC_KEY (ECDSA P-256 PEM)")
        data = await file.read(96 * 1024 * 1024 + 1)
        if not data or len(data) > 96 * 1024 * 1024:
            raise HTTPException(413)
        try:
            payload = json.loads(manifest)
            key = serialization.load_pem_public_key(public.encode())
            if not isinstance(key, ec.EllipticCurvePublicKey) or not isinstance(key.curve, ec.SECP256R1):
                raise ValueError()
            key.verify(base64.b64decode(signature, validate=True), canonical(payload), ec.ECDSA(hashes.SHA256()))
            if not __import__("re").fullmatch(r"\d+\.\d+\.\d+", payload["version"]):
                raise ValueError()
            if (
                payload.get("platform") != "win-x64"
                or payload["sha256"] != hashlib.sha256(data).hexdigest()
                or payload["size"] != len(data)
            ):
                raise ValueError()
        except Exception:
            raise HTTPException(422, "Подпись, версия, размер или хеш релиза не прошли проверку")
        if db.scalar(select(AgentRelease).where(AgentRelease.version == payload["version"])):
            raise HTTPException(409, "Версия уже существует")
        r = AgentRelease(
            version=payload["version"], sha256=payload["sha256"], manifest=payload, signature=signature, package=data
        )
        db.add(r)
        db.flush()
        note_version(db, r.version)
        m.audit(db, u.username, "release.uploaded", r.id, {"version": r.version, "sha256": r.sha256})
        db.commit()
        return {"id": r.id}

    @app.patch("/api/v1/agent-releases/{release_id}")
    def release_publish(release_id: str, body: ToggleInput, u=Depends(permission("updates")), db=Depends(dbdep)):
        r = db.get(AgentRelease, release_id)
        if not r:
            raise HTTPException(404)
        r.enabled = body.enabled
        m.audit(db, u.username, "release.rollout_changed", r.id, body.model_dump())
        db.commit()
        return {"ok": True}

    def assigned_release(r, endpoint):
        return (
            r.enabled
            and (not r.manifest.get("endpoint_ids") or endpoint.id in r.manifest["endpoint_ids"])
            and (not r.manifest.get("group") or r.manifest["group"] == endpoint.group)
        )

    @app.get("/api/v1/agents/update")
    def agent_update(x=Depends(m.agent), db=Depends(dbdep)):
        def version(v):
            try:
                return tuple(map(int, v.split(".")))
            except ValueError:
                return (0,)

        candidates = [
            r
            for r in db.scalars(select(AgentRelease).where(AgentRelease.enabled == True))
            if assigned_release(r, x)
            and (
                version(r.version) > version(x.agent_version)
                or r.manifest.get("allow_downgrade") is True
                and r.version != x.agent_version
            )
        ]
        if not candidates:
            return {"update": None}
        r = max(candidates, key=lambda r: version(r.version))
        return {
            "update": {
                "id": r.id,
                "manifest_json": canonical(r.manifest).decode(),
                "signature": r.signature,
                "package_url": "api/v1/agents/update/" + r.id + "/package",
            }
        }

    @app.get("/api/v1/agents/update/{release_id}/package")
    def agent_package(release_id: str, x=Depends(m.agent), db=Depends(dbdep)):
        r = db.get(AgentRelease, release_id)
        if not r or not assigned_release(r, x):
            raise HTTPException(404)
        return Response(r.package, media_type="application/octet-stream", headers={"X-Content-SHA256": r.sha256})
