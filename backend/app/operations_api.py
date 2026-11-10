import hashlib, hmac, json, os, secrets
from datetime import datetime, timezone, timedelta
from pathlib import Path
from typing import Literal
from uuid import UUID
from fastapi import Depends, HTTPException, Request, Response
from pydantic import BaseModel, Field, AwareDatetime, model_validator
from sqlalchemy import select, delete, func, text, case
from .database import (
    User,
    LoginSession,
    OperationalAlert,
    BackupRun,
    Setting,
    Endpoint,
    Publication,
    Incident,
    Integration,
    Event,
    UserAccessState,
    now,
)
from .database import UserRole
from .platform import canonical, secret_key, audit_integrity, effective_publications
from .registry import effective, set_roles, ensure_department
from .rules import assigned
from .watchdog import configuration, conditions, evaluate, timestamp


def access_version(u, db):
    state = db.get(UserAccessState, u.id)
    payload = {k: getattr(u, k) for k in ("id", "name", "role", "department", "enabled")}
    payload["revision"] = state.revision if state else 0
    payload["roles"] = sorted(effective(db, u)[0])
    return hashlib.sha256(canonical(payload)).hexdigest()


def bump_access_revision(db, user_id):
    state = db.get(UserAccessState, user_id)
    if state:
        state.revision += 1
    else:
        db.add(UserAccessState(user_id=user_id, revision=1))


class AccessInput(BaseModel):
    role: Literal["system_admin", "dlp_admin", "analyst", "auditor", "manager", "endpoint_user"]
    department: str = Field(default="", max_length=200)
    name: str = Field(min_length=2, max_length=200)
    expected_version: str = Field(pattern=r"^[a-f0-9]{64}$")
    reason: str = Field(min_length=5, max_length=1000)
    extra_roles: list[Literal["system_admin", "dlp_admin", "analyst", "auditor", "manager", "endpoint_user"]] = Field(
        default_factory=list, max_length=5
    )

    @model_validator(mode="after")
    def check_department(self):
        if len(self.name.strip()) < 2:
            raise ValueError("Укажите имя пользователя")
        if "manager" in {self.role, *self.extra_roles} and not self.department.strip():
            raise ValueError("У руководителя должно быть подразделение")
        return self


class MonitorConfig(BaseModel):
    offline_seconds: int = Field(default=180, ge=60, le=86400)
    delivery_grace_seconds: int = Field(default=180, ge=60, le=86400)
    backup_max_hours: int = Field(default=24, ge=1, le=720)
    restore_max_days: int = Field(default=30, ge=1, le=365)
    critical_minutes: int = Field(default=240, ge=15, le=10080)
    high_minutes: int = Field(default=1440, ge=15, le=43200)
    medium_minutes: int = Field(default=4320, ge=15, le=86400)
    low_minutes: int = Field(default=10080, ge=15, le=129600)

    @model_validator(mode="after")
    def ordered_targets(self):
        if not self.critical_minutes <= self.high_minutes <= self.medium_minutes <= self.low_minutes:
            raise ValueError("Сроки расследования должны возрастать от critical к low")
        return self


class Acknowledge(BaseModel):
    comment: str = Field(min_length=5, max_length=2000)


class BackupInput(BaseModel):
    run_id: UUID
    kind: Literal["backup", "restore"]
    status: Literal["succeeded", "failed"]
    occurred_at: AwareDatetime
    archive_name: str = Field(min_length=1, max_length=200, pattern=r"^[^\x00-\x1f\x7f/\\]+$")
    sha256: str = Field(pattern=r"^[a-fA-F0-9]{64}$")
    size: int = Field(ge=0, le=100 * 1024**4)
    verification: str = Field(default="", max_length=1000)

    @model_validator(mode="after")
    def check_record(self):
        if self.occurred_at > datetime.now(timezone.utc) + timedelta(minutes=5):
            raise ValueError("Время результата не может быть в будущем")
        if self.status == "succeeded" and self.size == 0:
            raise ValueError("Пустой архив не подтверждает успешную копию")
        if self.kind == "restore" and self.status == "succeeded" and len(self.verification.strip()) < 20:
            raise ValueError("Опишите выполненную проверку восстановления")
        return self


def backup_json(b):
    return {
        k: getattr(b, k)
        for k in (
            "id",
            "kind",
            "status",
            "occurred_at",
            "received_at",
            "archive_name",
            "sha256",
            "size",
            "verification",
        )
    }


def readiness(db, m):
    config = configuration(db)
    clock = datetime.now(timezone.utc)
    endpoints = list(db.scalars(select(Endpoint)))
    enabled = [e for e in endpoints if e.enabled]
    online = [e for e in enabled if (clock - timestamp(e.last_seen)).total_seconds() <= config["offline_seconds"]]
    publications = effective_publications(db, clock)
    sources = list(db.scalars(select(Integration).where(Integration.enabled == True)))
    issues = list(conditions(db, clock).values())
    admins = list(
        db.scalars(
            select(User).where(
                User.enabled == True,
                User.role.in_(m.PRIVILEGED)
                | User.id.in_(select(UserRole.user_id).where(UserRole.role_id.in_(m.PRIVILEGED))),
            )
        )
    )
    any_assigned = {e.id for e in enabled if any(assigned(p.config, e) for p in publications)}
    coverage = []
    for channel in ("usb", "file", "email", "web", "print"):
        policies = [p for p in publications if p.config["channel"] == channel]
        targeted = {e.id for e in enabled if any(assigned(p.config, e) for p in policies)}
        observed = {e.id for e in online if channel + ".audit" in e.capabilities}
        integrations = [s for s in sources if s.channel == channel]
        latest = db.scalar(select(func.max(Event.received_at)).where(Event.event_type.like(channel + ".%")))
        coverage.append(
            {
                "channel": channel,
                "published_policies": len(policies),
                "targeted_endpoints": len(targeted),
                "online_agent_observers": len(observed),
                "enabled_integrations": len(integrations),
                "last_event_received": latest,
                "enforcement": "Требует отдельного подтверждения; показатели назначения/наблюдения не доказывают предотвращение",
            }
        )
    backups = {
        kind: db.scalar(
            select(BackupRun)
            .where(BackupRun.kind == kind, BackupRun.status == "succeeded")
            .order_by(BackupRun.occurred_at.desc())
            .limit(1)
        )
        for kind in ("backup", "restore")
    }
    monitor = db.get(Setting, "monitor_last_run")
    return {
        "schema": "university-dlp.readiness.v1",
        "generated_at": clock.isoformat(),
        "server_version": m.app.version,
        "state": (
            "unknown"
            if not enabled
            else (
                "requires_attention"
                if issues
                or len(any_assigned) < len(enabled)
                or not m.MFA_REQUIRED
                or any(not a.mfa_enabled for a in admins)
                else "checks_passed_with_external_acceptance_pending"
            )
        ),
        "fleet": {
            "registered": len(endpoints),
            "enabled": len(enabled),
            "online": len(online),
            "offline": len(enabled) - len(online),
            "disabled": len(endpoints) - len(enabled),
        },
        "security": {
            "mfa_enforced": m.MFA_REQUIRED,
            "mfa_mode": m.MFA_MODE,
            "enabled_privileged_accounts": len(admins),
            "privileged_without_mfa": sum(not a.mfa_enabled for a in admins),
            "secure_cookies": m.COOKIE_SECURE,
        },
        "coverage": coverage,
        "operational_findings_total": len(issues),
        "operational_findings": [
            {k: v for k, v in i.items() if k not in ("details", "endpoint_id", "incident_id")}
            for i in sorted(
                issues, key=lambda item: {"critical": 0, "high": 1, "medium": 2, "low": 3}[item["severity"]]
            )[:200]
        ],
        "backups": {k: backup_json(v) if v else None for k, v in backups.items()},
        "monitor_last_run": monitor.value if monitor else None,
        "audit": audit_integrity(db),
        "external_acceptance_pending": [
            "Физическая USB-блокировка и откат на целевых Windows",
            "Установка подписанного агента и обновлений как службы",
            "Проверка реальных шлюзов, сети, Proxmox и эксплуатационных показателей",
        ],
        "note": "Снимок наблюдаемых данных. Сведения о резервировании сообщаются службой/оператором; содержимое архива сервер не проверяет. Отсутствие тревог не удостоверяет отсутствие утечки.",
    }


def install(app, m):
    dbdep = m.get_db
    permission = m.permitted

    @app.put("/api/v1/users/{user_id}/access")
    def edit_access(user_id: str, body: AccessInput, u=Depends(permission("users")), db=Depends(dbdep)):
        if db.bind.dialect.name == "sqlite":
            db.execute(text("UPDATE users SET enabled=enabled WHERE 0=1"))
        # Lock all administrators in a stable order before changing any of them.
        administrators = list(
            db.scalars(
                select(User)
                .where(User.enabled == True, User.role == "system_admin")
                .order_by(User.id)
                .with_for_update()
                .execution_options(populate_existing=True)
            )
        )
        actor = db.scalar(
            select(User).where(User.id == u.id).with_for_update().execution_options(populate_existing=True)
        )
        if not actor or not actor.enabled or "users" not in effective(db, actor)[1]:
            raise HTTPException(403, "Полномочия администратора уже отозваны")
        x = db.scalar(
            select(User).where(User.id == user_id).with_for_update().execution_options(populate_existing=True)
        )
        if not x:
            raise HTTPException(404)
        if x.id == u.id:
            raise HTTPException(409, "Собственные полномочия меняет другой администратор")
        if body.expected_version != access_version(x, db):
            raise HTTPException(409, "Права уже изменились. Обновите список пользователей.")
        if x.enabled and x.role == "system_admin" and body.role != "system_admin" and len(administrators) <= 1:
            raise HTTPException(409, "Нельзя убрать последнего действующего системного администратора")
        before = {k: getattr(x, k) for k in ("role", "department", "name")} | {"roles": sorted(effective(db, x)[0])}
        x.role, x.department, x.name = body.role, body.department.strip(), body.name.strip()
        roles = set_roles(db, x, body.extra_roles)
        ensure_department(db, x.department)
        bump_access_revision(db, x.id)
        db.execute(delete(LoginSession).where(LoginSession.user_id == x.id))
        m.audit(
            db,
            u.username,
            "user.access_changed",
            x.username,
            {
                "before": before,
                "after": {"role": x.role, "roles": roles, "department": x.department, "name": x.name},
                "reason": body.reason,
                "sessions_revoked": True,
            },
        )
        db.commit()
        return m.user_json(x)

    @app.get("/api/v1/operations/alerts")
    def alerts(
        status: str = "",
        kind: str = "",
        severity: str = "",
        offset: int = 0,
        limit: int = 100,
        u=Depends(permission("read")),
        db=Depends(dbdep),
    ):
        stmt = select(OperationalAlert)
        if status == "active":
            stmt = stmt.where(OperationalAlert.status != "resolved")
        elif status:
            stmt = stmt.where(OperationalAlert.status == status)
        if kind:
            stmt = stmt.where(OperationalAlert.kind == kind)
        if severity:
            stmt = stmt.where(OperationalAlert.severity == severity)
        total = db.scalar(select(func.count()).select_from(stmt.subquery()))
        priority = case(
            (OperationalAlert.severity == "critical", 0),
            (OperationalAlert.severity == "high", 1),
            (OperationalAlert.severity == "medium", 2),
            else_=3,
        )
        rows = db.scalars(
            stmt.order_by(priority, OperationalAlert.last_seen.desc(), OperationalAlert.id)
            .offset(max(0, offset))
            .limit(min(max(limit, 1), 500))
        )
        monitor = db.get(Setting, "monitor_last_run")
        return {
            "items": [
                {
                    k: getattr(a, k)
                    for k in (
                        "id",
                        "kind",
                        "severity",
                        "title",
                        "endpoint_id",
                        "incident_id",
                        "status",
                        "first_seen",
                        "last_seen",
                        "resolved_at",
                        "episodes",
                        "details",
                    )
                }
                | {"history": a.history[-100:], "history_total": len(a.history)}
                for a in rows
            ],
            "total": total,
            "last_check": monitor.value.get("checked_at") if monitor else None,
        }

    @app.post("/api/v1/operations/check")
    def check(u=Depends(permission("settings")), db=Depends(dbdep)):
        return evaluate(db)

    @app.post("/api/v1/operations/alerts/{alert_id}/acknowledge")
    def acknowledge(alert_id: str, body: Acknowledge, u=Depends(permission("investigate")), db=Depends(dbdep)):
        if db.bind.dialect.name == "postgresql":
            db.execute(__import__("sqlalchemy").text("SELECT pg_advisory_xact_lock(841935019)"))
        a = db.scalar(select(OperationalAlert).where(OperationalAlert.id == alert_id).with_for_update())
        if not a:
            raise HTTPException(404)
        if a.status != "open":
            raise HTTPException(409, "Тревога уже принята или условие исчезло")
        a.status = "acknowledged"
        a.history = a.history + [{"at": now(), "action": "acknowledged", "actor": u.username, "comment": body.comment}]
        m.audit(db, u.username, "operations.alert_acknowledged", a.id, {"comment": body.comment})
        db.commit()
        return {"ok": True, "note": "Принятие тревоги не устраняет исходную причину."}

    @app.get("/api/v1/operations/monitor-config")
    def monitor_config(u=Depends(permission("settings")), db=Depends(dbdep)):
        return configuration(db)

    @app.put("/api/v1/operations/monitor-config")
    def set_config(body: MonitorConfig, u=Depends(permission("settings")), db=Depends(dbdep)):
        s = db.get(Setting, "operational_monitor")
        if not s:
            s = Setting(key="operational_monitor", value=body.model_dump())
            db.add(s)
        else:
            s.value = body.model_dump()
        m.audit(db, u.username, "operations.targets_changed", "", body.model_dump())
        db.commit()
        return {"ok": True}

    @app.get("/api/v1/operations/backups")
    def backups(u=Depends(permission("settings")), db=Depends(dbdep)):
        return [backup_json(b) for b in db.scalars(select(BackupRun).order_by(BackupRun.received_at.desc()).limit(100))]

    @app.post("/api/v1/operations/backups/report")
    def backup_report(body: BackupInput, request: Request, db=Depends(dbdep)):
        expected = os.getenv("DLP_BACKUP_REPORT_TOKEN", "")
        if not expected and os.getenv("DLP_BACKUP_REPORT_TOKEN_FILE"):
            expected = Path(os.environ["DLP_BACKUP_REPORT_TOKEN_FILE"]).read_text().strip()
        received = request.headers.get("authorization", "").removeprefix("Bearer ")
        if not expected or not secrets.compare_digest(expected.encode(), received.encode()):
            raise HTTPException(401)
        values = {
            "kind": body.kind,
            "status": body.status,
            "occurred_at": body.occurred_at.astimezone(timezone.utc).isoformat(),
            "archive_name": body.archive_name,
            "sha256": body.sha256.lower(),
            "size": body.size,
            "verification": body.verification,
        }
        existing = db.get(BackupRun, str(body.run_id))
        if existing:
            if any(getattr(existing, k) != v for k, v in values.items()):
                raise HTTPException(409, "Идентификатор отчёта уже использован с другими данными")
            return {"id": existing.id, "duplicate": True}
        record = BackupRun(id=str(body.run_id), **values)
        db.add(record)
        m.audit(
            db,
            "backup-service",
            "backup." + body.kind + "." + body.status,
            record.id,
            {"sha256": record.sha256, "size": record.size, "reported_at": record.occurred_at},
        )
        db.commit()
        return {"id": record.id, "duplicate": False}

    @app.get("/api/v1/operations/readiness")
    def readiness_view(u=Depends(permission("audit")), db=Depends(dbdep)):
        return readiness(db, m)

    @app.get("/api/v1/operations/readiness/download")
    def readiness_download(u=Depends(permission("export")), db=Depends(dbdep)):
        if "audit" not in effective(db, u)[1]:
            raise HTTPException(403)
        report = readiness(db, m)
        signature = hmac.new(
            secret_key("DLP_AUDIT_KEY", "audit.key"), b"readiness-report:v1:" + canonical(report), hashlib.sha256
        ).hexdigest()
        m.audit(db, u.username, "operations.readiness_exported", "", {"generated_at": report["generated_at"]})
        db.commit()
        return Response(
            json.dumps({"report": report, "hmac_sha256": signature}, ensure_ascii=False, indent=2),
            media_type="application/json",
            headers={"Content-Disposition": 'attachment; filename="dlp-readiness.json"'},
        )

    @app.post("/api/v1/operations/readiness/verify")
    def readiness_verify(body: dict, u=Depends(permission("audit"))):
        report = body.get("report", {})
        expected = hmac.new(
            secret_key("DLP_AUDIT_KEY", "audit.key"), b"readiness-report:v1:" + canonical(report), hashlib.sha256
        ).hexdigest()
        return {
            "valid": hmac.compare_digest(expected.encode(), str(body.get("hmac_sha256", "")).encode()),
            "note": "Проверка целостности снимка не удостоверяет актуальность или промышленную готовность.",
        }
