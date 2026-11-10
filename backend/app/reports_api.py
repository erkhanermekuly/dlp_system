"""Operational reports of specification 8.5 and their CSV exports.
Department-scoped roles (руководитель подразделения) only ever receive rows of their own department."""

import csv
import io
from collections import defaultdict
from datetime import datetime, timezone, timedelta
from fastapi import Depends, Response
from sqlalchemy import select, func
from .database import Endpoint, Incident, IncidentAction, Audit, Policy
from .platform import effective_publications
from .registry import effective, target_version, version_tuple
from .rules import assigned
from .watchdog import configuration as monitor_configuration

SERVICE_ACTORS = ["system", "monitor", "agent", "backup-service", "maintenance", "demo-fixture"]


def csv_response(name, header, rows):
    def safe(value):
        # Neutralise spreadsheet formulas in exported text.
        text = "" if value is None else str(value)
        return "'" + text if text.lstrip().startswith(("=", "+", "-", "@", "\t", "\r")) else text

    output = io.StringIO()
    writer = csv.writer(output)
    writer.writerow(header)
    for row in rows:
        writer.writerow([safe(v) for v in row])
    return Response(
        "﻿" + output.getvalue(),
        media_type="text/csv; charset=utf-8",
        headers={"Content-Disposition": f'attachment; filename="{name}"'},
    )


def hours_between(start, end):
    return round((datetime.fromisoformat(end) - datetime.fromisoformat(start)).total_seconds() / 3600, 1)


def install(app, m):
    dbdep = m.get_db
    permission = m.permitted

    def scoped_endpoints(db, u):
        scope = m.department_scope(db, u)
        stmt = select(Endpoint)
        return list(db.scalars(stmt if scope is None else stmt.where(Endpoint.department == scope))), scope

    @app.get("/api/v1/reports/operational")
    def operational(days: int = 30, u=Depends(permission("reports")), db=Depends(dbdep)):
        days = min(max(days, 1), 365)
        clock = datetime.now(timezone.utc)
        cutoff = (clock - timedelta(days=days)).isoformat()
        permissions = effective(db, u)[1]
        endpoints, scope = scoped_endpoints(db, u)
        offline_seconds = monitor_configuration(db)["offline_seconds"]
        target = target_version(db)
        states = {e.id: m.endpoint_json(e, offline_seconds)["status"] for e in endpoints}
        offline = [
            {"hostname": e.hostname, "department": e.department, "last_seen": e.last_seen}
            for e in endpoints
            if states[e.id] == "offline"
        ]
        outdated = [
            {"hostname": e.hostname, "department": e.department, "agent_version": e.agent_version}
            for e in endpoints
            if e.registered and version_tuple(e.agent_version) < version_tuple(target)
        ]
        # Policy delivery: what the server published versus what each reachable agent confirmed.
        # Department-scoped roles do not see which rules exist, exactly as in the summary.
        application, errors = [], []
        for p in (effective_publications(db, clock) if scope is None else []):
            targeted = [e for e in endpoints if e.enabled and e.registered and assigned(p.config, e)]
            confirmed = 0
            for e in targeted:
                receipt = e.policy_state.get(p.policy_id) if isinstance(e.policy_state, dict) else None
                receipt = receipt if isinstance(receipt, dict) else {}
                if receipt.get("version") == p.version and receipt.get("status") not in ("failed", "unsupported"):
                    confirmed += 1
                elif states[e.id] != "offline":
                    errors.append(
                        {
                            "hostname": e.hostname,
                            "department": e.department,
                            "policy": p.config["name"],
                            "expected_version": p.version,
                            "reported_version": receipt.get("version"),
                            "reported_status": receipt.get("status") or "нет подтверждения",
                        }
                    )
            application.append(
                {
                    "policy": p.config["name"],
                    "version": p.version,
                    "mode": p.config["mode"],
                    "targeted": len(targeted),
                    "confirmed": confirmed,
                }
            )
        # Investigation outcomes come from the relational action log.
        incident_stmt = (
            select(Incident, Endpoint)
            .join(Endpoint, Incident.endpoint_id == Endpoint.id)
            .where(Incident.created_at >= cutoff)
        )
        if scope is not None:
            incident_stmt = incident_stmt.where(Endpoint.department == scope)
        incidents = list(db.execute(incident_stmt))
        closing = {}
        if incidents:
            ids = [i.id for i, _ in incidents]
            for chunk in range(0, len(ids), 500):
                for action in db.scalars(
                    select(IncidentAction)
                    .where(
                        IncidentAction.incident_id.in_(ids[chunk : chunk + 500]),
                        IncidentAction.status.in_(["closed", "false_positive", "confirmed"]),
                    )
                    .order_by(IncidentAction.at)
                ):
                    closing[action.incident_id] = action  # the last decisive action wins
        by_status = defaultdict(int)
        for i, _ in incidents:
            by_status[i.status] += 1
        finished = [
            (i, ep, closing[i.id])
            for i, ep in incidents
            if i.status in ("closed", "false_positive") and i.id in closing
        ]
        durations = [hours_between(i.created_at, action.at) for i, _, action in finished]
        results = [
            {
                "number": i.number,
                "title": i.title,
                "severity": i.severity,
                "status": i.status,
                "department": ep.department,
                "assignee": i.assignee,
                "resolution": i.resolution,
                "closed_at": action.at,
                "hours_to_close": hours_between(i.created_at, action.at),
            }
            for i, ep, action in sorted(finished, key=lambda row: row[2].at, reverse=True)[:100]
        ]
        admin = []
        if "audit" in permissions:
            rows = db.execute(
                select(Audit.actor, Audit.action, func.count())
                .where(Audit.created_at >= cutoff, Audit.actor.not_in(SERVICE_ACTORS), Audit.actor.not_like("agent:%"))
                .group_by(Audit.actor, Audit.action)
            )
            per_actor = defaultdict(lambda: {"total": 0, "actions": {}})
            for actor, action, count in rows:
                per_actor[actor]["total"] += count
                per_actor[actor]["actions"][action] = count
            admin = [
                {
                    "actor": actor,
                    "total": value["total"],
                    "top_actions": sorted(value["actions"].items(), key=lambda kv: -kv[1])[:5],
                }
                for actor, value in sorted(per_actor.items(), key=lambda kv: -kv[1]["total"])
            ]
        return {
            "days": days,
            "generated_at": clock.isoformat(),
            "scope": scope or "Все подразделения",
            "agent_target_version": target,
            "offline": offline[:500],
            "outdated": outdated[:500],
            "policy_application": application,
            "policy_errors": errors[:500],
            "investigations": {
                "total": len(incidents),
                "by_status": dict(by_status),
                "average_hours_to_close": round(sum(durations) / len(durations), 1) if durations else None,
                "results": results,
            },
            "admin_actions": admin,
            "note": "Подтверждение политики агентом означает доставку конфигурации, а не доказанное предотвращение действия.",
        }

    @app.get("/api/v1/reports/incidents.csv")
    def incidents_csv(severity: str = "", status: str = "", u=Depends(permission("export")), db=Depends(dbdep)):
        stmt = select(Incident, Endpoint).join(Endpoint, Incident.endpoint_id == Endpoint.id)
        scope = m.department_scope(db, u)
        if scope is not None:
            stmt = stmt.where(Endpoint.department == scope)
        if severity:
            stmt = stmt.where(Incident.severity == severity)
        if status:
            stmt = stmt.where(Incident.status == status)
        rows = db.execute(stmt.order_by(Incident.created_at.desc()).limit(10000)).all()
        names = {p.id: p.name for p in db.scalars(select(Policy))}
        m.audit(db, u.username, "report.exported", "incidents.csv", {"rows": len(rows)})
        db.commit()
        return csv_response(
            "incidents.csv",
            [
                "Номер",
                "Создан UTC",
                "Компьютер",
                "Подразделение",
                "Политика",
                "Критичность",
                "Статус",
                "Ответственный",
                "Итог расследования",
                "Событий",
                "Обновлён UTC",
            ],
            [
                (
                    i.number,
                    i.created_at,
                    ep.hostname,
                    ep.department,
                    names.get(i.policy_id, i.title),
                    i.severity,
                    i.status,
                    i.assignee,
                    i.resolution,
                    len(i.event_ids),
                    i.updated_at,
                )
                for i, ep in rows
            ],
        )

    @app.get("/api/v1/reports/endpoints.csv")
    def endpoints_csv(u=Depends(permission("export")), db=Depends(dbdep)):
        endpoints, _ = scoped_endpoints(db, u)
        offline_seconds = monitor_configuration(db)["offline_seconds"]
        target = target_version(db)
        m.audit(db, u.username, "report.exported", "endpoints.csv", {"rows": len(endpoints)})
        db.commit()
        return csv_response(
            "endpoints.csv",
            [
                "Компьютер",
                "Подразделение",
                "Группы",
                "Статус",
                "Пользователь",
                "IP",
                "ОС",
                "Версия агента",
                "Устарела",
                "Зарегистрирован UTC",
                "Последняя связь UTC",
            ],
            [
                (
                    e.hostname,
                    e.department,
                    "; ".join(sorted(e.group_names)),
                    m.endpoint_json(e, offline_seconds)["status"],
                    e.username,
                    e.ip,
                    e.os,
                    e.agent_version,
                    "да" if version_tuple(e.agent_version) < version_tuple(target) else "нет",
                    e.enrolled_at,
                    e.last_seen,
                )
                for e in sorted(endpoints, key=lambda e: e.hostname)
            ],
        )
