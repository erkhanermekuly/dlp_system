"""Evaluate observable operational conditions; never infer a leak or successful enforcement."""

import asyncio
import logging
import os
from datetime import datetime, timezone, timedelta
from sqlalchemy import select, text
from .database import (
    Session,
    OperationalAlert,
    BackupRun,
    Endpoint,
    Publication,
    Incident,
    EnforcementTest,
    Event,
    Setting,
    Integration,
    User,
    now,
)
from .platform import signed_audit, effective_publications, enforcement_mechanism
from .rules import assigned

DEFAULTS = {
    "offline_seconds": 180,
    "delivery_grace_seconds": 180,
    "backup_max_hours": 24,
    "restore_max_days": 30,
    "critical_minutes": 240,
    "high_minutes": 1440,
    "medium_minutes": 4320,
    "low_minutes": 10080,
}


def configuration(db):
    setting = db.get(Setting, "operational_monitor")
    return DEFAULTS | (setting.value if setting else {})


def timestamp(value):
    return datetime.fromisoformat(value).astimezone(timezone.utc)


def conditions(db, clock=None):
    clock = clock or datetime.now(timezone.utc)
    config = configuration(db)
    found = {}
    endpoints = {
        e.id: e for e in db.scalars(select(Endpoint).where(Endpoint.enabled == True, Endpoint.registered == True))
    }
    # Published policies still waiting for their «дата начала действия» are not expected on agents yet.
    publications = effective_publications(db, clock)

    def in_force_since(p):
        start = p.config.get("effective_from")
        return max(timestamp(p.published_at), timestamp(start)) if start else timestamp(p.published_at)

    by_hostname = {}
    for e in endpoints.values():
        by_hostname.setdefault(e.hostname.casefold(), []).append(e)
    integration_coverage = {channel: set() for channel in ("email", "web", "print")}
    for source in db.scalars(select(Integration).where(Integration.enabled == True)):
        integration_coverage[source.channel].update(source.endpoint_ids)
    latest_tests = {}
    if any(p.config["mode"] == "block" for p in publications):
        for test in db.scalars(
            select(EnforcementTest).order_by(EnforcementTest.tested_at).execution_options(yield_per=500)
        ):
            latest_tests[(test.endpoint_id, test.mechanism)] = test

    def add(key, kind, title, severity="high", endpoint_id=None, incident_id=None, details=None):
        found[key] = {
            "kind": kind,
            "title": title,
            "severity": severity,
            "endpoint_id": endpoint_id,
            "incident_id": incident_id,
            "details": details or {},
        }

    for e in endpoints.values():
        age = (clock - timestamp(e.last_seen)).total_seconds()
        if age > config["offline_seconds"]:
            add(
                "offline:" + e.id,
                "agent_offline",
                "Нет связи: " + e.hostname,
                endpoint_id=e.id,
                details={"last_seen": e.last_seen, "seconds_since_heartbeat": int(age)},
            )
        scoped = [p for p in publications if assigned(p.config, e)]
        if not scoped and clock >= timestamp(e.enrolled_at) + timedelta(seconds=config["delivery_grace_seconds"]):
            add("coverage:" + e.id, "policy_missing", "Нет назначенных политик: " + e.hostname, endpoint_id=e.id)
        for p in scoped:
            if p.config["mode"] == "block":
                test = latest_tests.get((e.id, enforcement_mechanism(p.config)))
                if (
                    not test
                    or timestamp(test.expires_at) <= clock
                    or test.os != e.os
                    or test.agent_version != e.agent_version
                    or "usb.policy" not in e.capabilities
                ):
                    add(
                        "enforcement:" + e.id + ":" + p.policy_id,
                        "enforcement_review",
                        "Требуется повторное испытание USB: " + e.hostname,
                        "critical",
                        e.id,
                        details={
                            "policy_id": p.policy_id,
                            "version": p.version,
                            "effect": "Тревога не отменяет и не подтверждает действующий системный запрет",
                        },
                    )
            grace = max(timestamp(e.enrolled_at), in_force_since(p)) + timedelta(
                seconds=config["delivery_grace_seconds"]
            )
            if age <= config["offline_seconds"] and clock >= grace:
                receipt = e.policy_state.get(p.policy_id, {})
                expected_status = {"configured_pending_test"} if p.config["mode"] == "block" else {"audit"}
                if (
                    not isinstance(receipt, dict)
                    or receipt.get("version") != p.version
                    or receipt.get("status") not in expected_status
                ):
                    add(
                        "policy:" + e.id + ":" + p.policy_id,
                        "policy_delivery",
                        "Нет подтверждения актуальной политики: " + e.hostname,
                        endpoint_id=e.id,
                        details={"policy_id": p.policy_id, "expected_version": p.version, "reported": receipt},
                    )
                channel = p.config["channel"]
                if channel in ("usb", "file") and channel + ".audit" not in e.capabilities:
                    add(
                        "observer:" + e.id + ":" + channel,
                        "observation_missing",
                        "Агент не подтвердил наблюдение " + channel + ": " + e.hostname,
                        endpoint_id=e.id,
                        details={
                            "channel": channel,
                            "note": "Получение политики не означает, что соответствующий наблюдатель работает",
                        },
                    )
            channel = p.config["channel"]
            if channel in integration_coverage and e.id not in integration_coverage[channel] and clock >= grace:
                add(
                    "integration:" + e.id + ":" + channel,
                    "integration_missing",
                    "Нет источника " + channel + " для " + e.hostname,
                    endpoint_id=e.id,
                    details={"channel": channel, "policy_id": p.policy_id},
                )
    # The same computer enrolled twice leaves two active records; an administrator must retire the stale one.
    for name, same in by_hostname.items():
        if len(same) > 1:
            newest = max(same, key=lambda e: e.enrolled_at)
            add(
                "duplicate:" + name[:150],
                "duplicate_hostname",
                "Повторная регистрация компьютера: " + newest.hostname,
                "medium",
                newest.id,
                details={
                    "endpoint_ids": sorted(e.id for e in same),
                    "latest_enrollment": newest.enrolled_at,
                    "action": "Отзовите регистрацию устаревшей записи в реестре устройств",
                },
            )
    for severity in ("critical", "high", "medium", "low"):
        deadline = clock - timedelta(minutes=config[severity + "_minutes"])
        query = select(Incident).where(
            Incident.status.not_in(["closed", "false_positive"]),
            Incident.severity == severity,
            Incident.created_at < deadline.isoformat(),
        )
        for i in db.scalars(query):
            add(
                "sla:" + i.id,
                "incident_overdue",
                "Просрочено расследование " + i.number,
                severity,
                i.endpoint_id,
                i.id,
                {"created_at": i.created_at, "target_minutes": config[severity + "_minutes"], "assignee": i.assignee},
            )
    cutoff = (clock - timedelta(hours=1)).isoformat()
    for event in db.scalars(
        select(Event)
        .where(
            Event.event_type.in_(
                [
                    "agent.queue_overflow",
                    "agent.inspection_overflow",
                    "agent.enforcement_failed",
                    "agent.policy_error",
                    "agent.watcher_error",
                ]
            ),
            Event.received_at >= cutoff,
        )
        .order_by(Event.received_at.desc())
        .limit(5000)
    ):
        if event.endpoint_id in endpoints:
            key = "telemetry:" + event.endpoint_id + ":" + event.event_type
            if key not in found:
                add(
                    key,
                    "agent_error",
                    "Ошибка агента: " + endpoints[event.endpoint_id].hostname,
                    endpoint_id=event.endpoint_id,
                    details={"event_type": event.event_type, "event_id": event.id, "received_at": event.received_at},
                )
    # Backups are an operator/service assertion. Absence is unknown, never a successful backup.
    if endpoints:
        for kind, delta in [
            ("backup", timedelta(hours=config["backup_max_hours"])),
            ("restore", timedelta(days=config["restore_max_days"])),
        ]:
            latest = db.scalar(
                select(BackupRun)
                .where(BackupRun.kind == kind, BackupRun.status == "succeeded")
                .order_by(BackupRun.occurred_at.desc())
                .limit(1)
            )
            if not latest or timestamp(latest.occurred_at) < clock - delta:
                add(
                    "backup:" + kind,
                    "backup_stale",
                    "Нет актуального подтверждения " + ("резервной копии" if kind == "backup" else "восстановления"),
                    "high",
                    details={
                        "kind": kind,
                        "last_success": latest.occurred_at if latest else None,
                        "source": "Сообщения службы резервирования; содержимое архива сервером не проверялось",
                    },
                )
    for kind in ("backup", "restore"):
        last = db.scalar(
            select(BackupRun)
            .where(BackupRun.kind == kind)
            .order_by(BackupRun.occurred_at.desc(), BackupRun.received_at.desc())
            .limit(1)
        )
        if last and last.status == "failed":
            add(
                "backup-failed:" + kind,
                "backup_failed",
                "Служба сообщила об ошибке " + ("резервирования" if kind == "backup" else "восстановления"),
                "high",
                details={"run_id": last.id, "occurred_at": last.occurred_at, "kind": kind},
            )
    return found


def evaluate(db, clock=None):
    if db.bind.dialect.name == "postgresql":
        db.execute(text("SELECT pg_advisory_xact_lock(841935019)"))
    elif db.bind.dialect.name == "sqlite":
        # Acquire a write reservation before reading existing keys, avoiding duplicate monitor episodes.
        db.execute(text("UPDATE operational_alerts SET episodes=episodes WHERE 0=1"))
    detected = conditions(db, clock)
    stamp = (clock or datetime.now(timezone.utc)).isoformat()
    existing = {a.key: a for a in db.scalars(select(OperationalAlert))}
    opened = resolved = 0
    for key, attributes in detected.items():
        alert = existing.get(key)
        if not alert:
            alert = OperationalAlert(
                key=key,
                **attributes,
                first_seen=stamp,
                last_seen=stamp,
                history=[{"at": stamp, "action": "opened", "actor": "monitor"}],
            )
            db.add(alert)
            opened += 1
        else:
            for field, value in attributes.items():
                setattr(alert, field, value)
            alert.last_seen = stamp
            if alert.status == "resolved":
                alert.status = "open"
                alert.resolved_at = None
                alert.episodes += 1
                opened += 1
                alert.history = alert.history + [{"at": stamp, "action": "reopened", "actor": "monitor"}]
    for key, alert in existing.items():
        if key not in detected and alert.status != "resolved":
            alert.status = "resolved"
            alert.resolved_at = stamp
            resolved += 1
            alert.history = alert.history + [{"at": stamp, "action": "condition_cleared", "actor": "monitor"}]
    if opened or resolved:
        signed_audit(db, "monitor", "operations.alerts_changed", "", {"opened": opened, "resolved": resolved})
    setting = db.get(Setting, "monitor_last_run")
    if not setting:
        db.add(Setting(key="monitor_last_run", value={"checked_at": stamp}))
    else:
        setting.value = {"checked_at": stamp}
    db.commit()
    return {"checked_at": stamp, "detected": len(detected), "opened": opened, "resolved": resolved}


async def monitor_loop():
    try:
        interval = max(15, int(os.getenv("DLP_MONITOR_INTERVAL_SECONDS", "60")))
    except ValueError:
        interval = 60
    while True:
        await asyncio.sleep(interval)

        def tick():
            with Session() as db:
                evaluate(db)

        try:
            await asyncio.to_thread(tick)
        except asyncio.CancelledError:
            raise
        except Exception:
            logging.getLogger("dlp.monitor").exception("Operational monitor failed; next interval will retry")
