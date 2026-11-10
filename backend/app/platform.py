"""Platform services: stable publications, trusted media, retention and signed audit."""

import hashlib
import hmac
import json
import os
import secrets
from pathlib import Path
from types import SimpleNamespace
from datetime import datetime, timezone
from cryptography.fernet import Fernet
from sqlalchemy import select, text, func
from .database import (
    Publication,
    Policy,
    Audit,
    AuditSeal,
    TrustedDevice,
    Notification,
    Incident,
    EnforcementTest,
    Endpoint,
    now,
    uid,
)
from .registry import replace_assignments


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def secret_key(env, filename, fernet=False):
    value = os.getenv(env)
    if value:
        return value.encode()
    path = Path(os.getenv(env + "_FILE", "./data/" + filename))
    path.parent.mkdir(parents=True, exist_ok=True)
    try:
        with path.open("xb") as f:
            f.write(Fernet.generate_key() if fernet else secrets.token_hex(32).encode())
        path.chmod(0o600)
    except FileExistsError:
        pass
    return path.read_bytes()


def evidence_cipher():
    return Fernet(secret_key("DLP_EVIDENCE_KEY", "evidence.key", True))


def signed_audit(db, actor, action, target="", details=None):
    if db.bind.dialect.name == "postgresql":
        db.execute(text("SELECT pg_advisory_xact_lock(841935018)"))
    item = Audit(id=uid(), created_at=now(), actor=actor, action=action, target=target, details=details or {})
    db.add(item)
    db.flush()  # obtains SQLite write lock before reading the chain tail
    tail = db.scalar(select(AuditSeal).order_by(AuditSeal.sequence.desc()).limit(1))
    previous = tail.signature if tail else "0" * 64
    payload = {k: getattr(item, k) for k in ("id", "created_at", "actor", "action", "target", "details")}
    signature = hmac.new(
        secret_key("DLP_AUDIT_KEY", "audit.key"), previous.encode() + canonical(payload), hashlib.sha256
    ).hexdigest()
    db.add(AuditSeal(audit_id=item.id, previous=previous, signature=signature))
    db.flush()


def audit_integrity(db):
    previous = "0" * 64
    key = secret_key("DLP_AUDIT_KEY", "audit.key")
    count = 0
    sequence = 0
    rows = db.execute(
        select(AuditSeal, Audit)
        .outerjoin(Audit, AuditSeal.audit_id == Audit.id)
        .order_by(AuditSeal.sequence)
        .execution_options(yield_per=1000)
    )
    for seal, item in rows:
        if not item or seal.previous != previous:
            return {"valid": False, "failed_sequence": seal.sequence, "reason": "Удаление записи или разрыв цепочки"}
        payload = {k: getattr(item, k) for k in ("id", "created_at", "actor", "action", "target", "details")}
        expected = hmac.new(key, previous.encode() + canonical(payload), hashlib.sha256).hexdigest()
        if not hmac.compare_digest(expected, seal.signature):
            return {"valid": False, "failed_sequence": seal.sequence, "reason": "Подпись записи не совпадает"}
        previous = seal.signature
        count += 1
        sequence = seal.sequence
    checkpoint = {"sequence": sequence, "signature": previous, "verified_at": now()}
    checkpoint["checkpoint_hmac"] = hmac.new(key, canonical(checkpoint), hashlib.sha256).hexdigest()
    return {
        "valid": True,
        "sealed": count,
        "legacy_unsigned": db.scalar(select(func.count()).select_from(Audit)) - count,
        "checkpoint": checkpoint,
        "note": "Сохраните checkpoint вне сервера. Защита не распространяется на компрометацию хоста с ключом HMAC.",
    }


def initialize_publications(db):
    # Preserve policies published by v0.1.0 when upgrading an existing installation.
    for p in db.scalars(select(Policy).where(Policy.status == "active")):
        if not db.get(Publication, p.id):
            db.add(Publication(policy_id=p.id, version=p.version, config=p.config, author="migration-0.2.0"))
            replace_assignments(db, p.id, p.version, p.config)
    db.commit()


def in_effect(config, clock=None):
    """False while a published policy still waits for its «дата начала действия»."""
    start = config.get("effective_from")
    if not start:
        return True
    try:
        return datetime.fromisoformat(start) <= (clock or datetime.now(timezone.utc))
    except ValueError:
        return True


def effective_publications(db, clock=None, include_scheduled=False):
    return [
        p
        for p in db.scalars(select(Publication).where(Publication.enabled == True))
        if include_scheduled or in_effect(p.config, clock)
    ]


def active_policies(db, include_scheduled=False):
    return [
        SimpleNamespace(
            id=p.policy_id,
            name=p.config["name"],
            config=p.config,
            version=p.version,
            status="active",
            updated_at=p.published_at,
        )
        for p in effective_publications(db, include_scheduled=include_scheduled)
    ]


def publish(db, policy, author):
    p = db.get(Publication, policy.id)
    if not p:
        p = Publication(policy_id=policy.id, version=policy.version, config=policy.config, author=author)
        db.add(p)
    else:
        p.version, p.config, p.author, p.enabled, p.published_at = policy.version, policy.config, author, True, now()
    replace_assignments(db, policy.id, policy.version, policy.config)


def trusted(db, serial, endpoint):
    """A serial is trusted for this device only inside its department/group scope and before expiry."""
    device = db.scalar(select(TrustedDevice).where(TrustedDevice.serial == serial, TrustedDevice.enabled == True))
    return bool(
        device
        and (not device.department or device.department == endpoint.department)
        and (not device.group or device.group in endpoint.group_names)
        and device.expires_at > now()
    )


def notify_incident(db, incident):
    db.flush()
    db.add(Notification(incident_id=incident.id, title=incident.title, severity=incident.severity))


def block_publish_error(db, config):
    if config["mode"] == "approval":
        return "Approval управляет запросами доверия USB, но не перехватывает операцию. Этот режим нельзя публиковать как блокировку."
    if config["mode"] != "block":
        return None
    if (
        config["channel"] != "usb"
        or config.get("condition") != "any"
        or config.get("usb_action") not in ("deny_write", "deny_all")
        or config.get("exceptions")
        or not config.get("endpoint_ids")
    ):
        return "Block поддерживает только USB / любое событие / deny_write или deny_all без исключений, с явно перечисленными испытанными устройствами. Запрет действует на все съёмные диски."
    mechanism = enforcement_mechanism(config)
    for endpoint_id in config["endpoint_ids"]:
        endpoint = db.get(Endpoint, endpoint_id)
        # The protocol must describe this very mechanism: a write-only test does not admit a full read+write ban.
        test = db.scalar(
            select(EnforcementTest)
            .where(
                EnforcementTest.endpoint_id == endpoint_id,
                EnforcementTest.mechanism == mechanism,
                EnforcementTest.expires_at > now(),
            )
            .order_by(EnforcementTest.tested_at.desc())
            .limit(1)
        )
        if (
            not endpoint
            or not endpoint.enabled
            or "usb.policy" not in endpoint.capabilities
            or not test
            or test.os != endpoint.os
            or test.agent_version != endpoint.agent_version
        ):
            return "Для каждого целевого устройства нужен действующий протокол фактического запрета именно этим механизмом на этой ОС и версии агента."
    return None


def enforcement_mechanism(config):
    """Windows Removable Storage Access mechanism requested by a Block policy."""
    return "windows.removable_storage." + ("deny_all" if config.get("usb_action") == "deny_all" else "deny_write")
