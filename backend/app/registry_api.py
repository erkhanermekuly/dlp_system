"""Registry API: departments, device groups, registration lifecycle, device history,
removable-device inventory, agent versions and the role catalog."""

import secrets
from fastapi import Depends, HTTPException
from pydantic import BaseModel, Field
from sqlalchemy import select, func
from .database import (
    Department,
    EndpointGroup,
    EndpointGroupMember,
    Endpoint,
    User,
    Event,
    Audit,
    OperationalAlert,
    DeviceInventory,
    AgentVersion,
    AgentRelease,
    Role,
    RolePermission,
    Permission,
    UserRole,
    now,
)
from .registry import ensure_department, ensure_group, set_groups, target_version, set_target_version, version_tuple


class NameInput(BaseModel):
    name: str = Field(min_length=1, max_length=200)
    description: str = Field(default="", max_length=2000)


class GroupsInput(BaseModel):
    groups: list[str] = Field(min_length=1, max_length=20)


class ReasonInput(BaseModel):
    reason: str = Field(min_length=5, max_length=1000)


class TargetInput(BaseModel):
    version: str = Field(pattern=r"^\d+\.\d+\.\d+$", max_length=50)


def install(app, m):
    dbdep = m.get_db
    permission = m.permitted

    @app.get("/api/v1/departments")
    def departments(u=Depends(permission("read")), db=Depends(dbdep)):
        devices = {
            row[0]: row[1]
            for row in db.execute(select(Endpoint.department, func.count()).group_by(Endpoint.department))
        }
        people = {row[0]: row[1] for row in db.execute(select(User.department, func.count()).group_by(User.department))}
        return [
            {"id": d.id, "name": d.name, "endpoints": devices.get(d.name, 0), "users": people.get(d.name, 0)}
            for d in db.scalars(select(Department).order_by(Department.name))
        ]

    @app.post("/api/v1/departments", status_code=201)
    def department_create(body: NameInput, u=Depends(permission("devices")), db=Depends(dbdep)):
        name = body.name.strip()
        if not name:
            raise HTTPException(422, "Укажите название подразделения")
        if db.scalar(select(Department).where(Department.name == name)):
            raise HTTPException(409, "Подразделение уже существует")
        row = ensure_department(db, name)
        m.audit(db, u.username, "department.created", name)
        db.commit()
        return {"id": row.id, "name": row.name}

    @app.get("/api/v1/endpoint-groups")
    def groups(u=Depends(permission("read")), db=Depends(dbdep)):
        members = {
            row[0]: row[1]
            for row in db.execute(
                select(EndpointGroupMember.group_id, func.count()).group_by(EndpointGroupMember.group_id)
            )
        }
        return [
            {"id": g.id, "name": g.name, "description": g.description, "endpoints": members.get(g.id, 0)}
            for g in db.scalars(select(EndpointGroup).order_by(EndpointGroup.name))
        ]

    @app.post("/api/v1/endpoint-groups", status_code=201)
    def group_create(body: NameInput, u=Depends(permission("devices")), db=Depends(dbdep)):
        name = body.name.strip()
        if not name:
            raise HTTPException(422, "Укажите название группы")
        if db.scalar(select(EndpointGroup).where(EndpointGroup.name == name)):
            raise HTTPException(409, "Группа уже существует")
        row = ensure_group(db, name)
        row.description = body.description
        m.audit(db, u.username, "group.created", name)
        db.commit()
        return {"id": row.id, "name": row.name}

    @app.put("/api/v1/endpoints/{endpoint_id}/groups")
    def endpoint_groups(endpoint_id: str, body: GroupsInput, u=Depends(permission("devices")), db=Depends(dbdep)):
        x = db.get(Endpoint, endpoint_id)
        if not x:
            raise HTTPException(404)
        before = sorted(x.group_names)
        names = set_groups(db, x, body.groups)
        if not names:
            raise HTTPException(422, "Укажите хотя бы одну группу")
        m.audit(db, u.username, "agent.groups_changed", x.id, {"before": before, "after": names})
        db.commit()
        return {
            "groups": sorted(names),
            "primary": x.group,
            "note": "Политики, назначенные группам, применяются с очередным опросом агента.",
        }

    @app.post("/api/v1/endpoints/{endpoint_id}/unregister")
    def endpoint_unregister(endpoint_id: str, body: ReasonInput, u=Depends(permission("devices")), db=Depends(dbdep)):
        """Revoke the registration itself: the stored agent credential is destroyed and the computer must enroll again."""
        x = db.get(Endpoint, endpoint_id)
        if not x:
            raise HTTPException(404)
        if not x.registered:
            raise HTTPException(409, "Регистрация уже отозвана")
        x.registered = False
        x.token_hash = m.digest(secrets.token_urlsafe(48))
        m.audit(db, u.username, "agent.unregistered", x.id, {"hostname": x.hostname, "reason": body.reason})
        db.commit()
        return {
            "ok": True,
            "status": "unregistered",
            "note": "Запись сохранена для истории. Для возврата компьютера выпустите новый токен регистрации.",
        }

    @app.get("/api/v1/endpoints/{endpoint_id}/history")
    def endpoint_history(endpoint_id: str, u=Depends(permission("read")), db=Depends(dbdep)):
        x = db.get(Endpoint, endpoint_id)
        if not x:
            raise HTTPException(404)
        labels = {
            "agent.enrolled": "Зарегистрирован",
            "agent.revoked": "Отключён администратором",
            "agent.enabled": "Включён администратором",
            "agent.unregistered": "Регистрация отозвана",
            "agent.groups_changed": "Изменены группы",
        }
        changes = [
            {
                "at": a.created_at,
                "change": labels[a.action],
                "actor": a.actor,
                "details": {k: v for k, v in (a.details or {}).items() if k in ("reason", "before", "after")},
            }
            for a in db.scalars(
                select(Audit)
                .where(Audit.target == x.id, Audit.action.in_(list(labels)))
                .order_by(Audit.created_at.desc())
                .limit(200)
            )
        ]
        alert_labels = {
            "opened": "Нет связи с агентом",
            "reopened": "Связь снова потеряна",
            "condition_cleared": "Связь восстановлена",
        }
        for alert in db.scalars(
            select(OperationalAlert).where(
                OperationalAlert.endpoint_id == x.id, OperationalAlert.kind == "agent_offline"
            )
        ):
            changes += [
                {"at": h["at"], "change": alert_labels[h["action"]], "actor": h.get("actor", "monitor"), "details": {}}
                for h in alert.history[-100:]
                if h.get("action") in alert_labels
            ]
        changes.sort(key=lambda row: row["at"], reverse=True)
        events = [
            m.event_json(e, x)
            for e in db.scalars(
                select(Event).where(Event.endpoint_id == x.id).order_by(Event.occurred_at.desc()).limit(50)
            )
        ]
        return {
            "status_changes": changes[:200],
            "events": events,
            "events_total": db.scalar(select(func.count()).select_from(Event).where(Event.endpoint_id == x.id)),
        }

    @app.get("/api/v1/device-inventory")
    def inventory(
        q: str = "", endpoint_id: str = "", trusted: str = "", u=Depends(permission("read")), db=Depends(dbdep)
    ):
        stmt = select(DeviceInventory, Endpoint).join(Endpoint, DeviceInventory.endpoint_id == Endpoint.id)
        if q:
            pattern = "%" + q[:200] + "%"
            stmt = stmt.where(
                DeviceInventory.serial.ilike(pattern)
                | DeviceInventory.model.ilike(pattern)
                | Endpoint.hostname.ilike(pattern)
            )
        if endpoint_id:
            stmt = stmt.where(DeviceInventory.endpoint_id == endpoint_id)
        if trusted in ("true", "false"):
            stmt = stmt.where(DeviceInventory.trusted == (trusted == "true"))
        return [
            {
                k: getattr(d, k)
                for k in (
                    "id",
                    "endpoint_id",
                    "serial",
                    "model",
                    "vendor",
                    "pnp_device_id",
                    "device_type",
                    "first_seen",
                    "last_seen",
                    "connections",
                    "trusted",
                )
            }
            | {"hostname": ep.hostname, "department": ep.department}
            for d, ep in db.execute(stmt.order_by(DeviceInventory.last_seen.desc()).limit(500))
        ]

    @app.get("/api/v1/agent-versions")
    def agent_versions(u=Depends(permission("read")), db=Depends(dbdep)):
        target = target_version(db)
        installed = {
            row[0]: row[1]
            for row in db.execute(
                select(Endpoint.agent_version, func.count())
                .where(Endpoint.registered == True)
                .group_by(Endpoint.agent_version)
            )
        }
        released = {r.version: r.enabled for r in db.scalars(select(AgentRelease))}
        known = {v.version: v for v in db.scalars(select(AgentVersion))}
        rows = []
        for version in sorted(set(known) | set(installed) | set(released) | {target}, key=version_tuple, reverse=True):
            if not version:
                continue
            row = known.get(version)
            rows.append(
                {
                    "version": version,
                    "status": (
                        "target"
                        if version == target
                        else "outdated" if version_tuple(version) < version_tuple(target) else "newer"
                    ),
                    "endpoints": installed.get(version, 0),
                    "release_uploaded": version in released,
                    "release_rollout": bool(released.get(version)),
                    "first_seen": row.first_seen if row else None,
                    "notes": row.notes if row else "",
                }
            )
        return {"target": target, "versions": rows}

    @app.put("/api/v1/agent-versions/target")
    def agent_target(body: TargetInput, u=Depends(permission("updates")), db=Depends(dbdep)):
        before = target_version(db)
        set_target_version(db, body.version)
        m.audit(db, u.username, "agent.target_version_changed", body.version, {"before": before})
        db.commit()
        return {"target": body.version, "note": "Версии ниже целевой считаются устаревшими в реестре и отчётах."}

    @app.get("/api/v1/roles")
    def roles(u=Depends(permission("users")), db=Depends(dbdep)):
        names = {p.id: p.name for p in db.scalars(select(Permission))}
        granted = {}
        for role_id, permission_id in db.execute(select(RolePermission.role_id, RolePermission.permission_id)):
            granted.setdefault(role_id, []).append(permission_id)
        holders = {
            row[0]: row[1] for row in db.execute(select(UserRole.role_id, func.count()).group_by(UserRole.role_id))
        }
        return [
            {
                "id": r.id,
                "name": r.name,
                "users": holders.get(r.id, 0),
                "permissions": [{"id": p, "name": names.get(p, p)} for p in sorted(granted.get(r.id, []))],
            }
            for r in db.scalars(select(Role).order_by(Role.id))
        ]
