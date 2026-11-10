"""Shared registry helpers: RBAC catalog, departments, device groups, agent versions,
removable-device inventory and policy assignments (specification section 10)."""

from sqlalchemy import select, delete, update
from sqlalchemy.exc import IntegrityError
from .database import (
    Role,
    Permission,
    RolePermission,
    UserRole,
    User,
    Department,
    EndpointGroup,
    EndpointGroupMember,
    AgentVersion,
    DeviceInventory,
    PolicyAssignment,
    now,
)

# Version of the agent built from this source tree. Administrators change the target in the console.
AGENT_TARGET_DEFAULT = "0.3.0"

ROLE_NAMES = {
    "system_admin": "Системный администратор",
    "dlp_admin": "Администратор DLP",
    "analyst": "Аналитик ИБ",
    "auditor": "Аудитор",
    "manager": "Руководитель подразделения",
    "endpoint_user": "Пользователь компьютера",
}
PERMISSION_NAMES = {
    "read": "Просмотр устройств, событий, инцидентов и политик",
    "devices": "Управление устройствами, группами и носителями",
    "users": "Управление пользователями и ролями",
    "audit": "Чтение журнала аудита",
    "export": "Экспорт данных",
    "reports": "Просмотр отчётов",
    "policies": "Изменение политик",
    "publish": "Утверждение и публикация политик",
    "investigate": "Расследование инцидентов",
    "evidence": "Доступ к доказательствам",
    "settings": "Параметры платформы",
    "integrations": "Управление интеграциями",
    "updates": "Управление версиями агента",
}


def sync_rbac(db, roles):
    """Keep the role/permission catalog equal to the built-in model and give every user a row for the primary role."""
    known_permissions = set(db.scalars(select(Permission.id)))
    for permission in sorted(set().union(*roles.values())):
        if permission not in known_permissions:
            db.add(Permission(id=permission, name=PERMISSION_NAMES.get(permission, permission)))
    known_roles = set(db.scalars(select(Role.id)))
    for role in roles:
        if role not in known_roles:
            db.add(Role(id=role, name=ROLE_NAMES.get(role, role)))
    db.flush()
    for role, wanted in roles.items():
        current = set(db.scalars(select(RolePermission.permission_id).where(RolePermission.role_id == role)))
        for permission in wanted - current:
            db.add(RolePermission(role_id=role, permission_id=permission))
        if current - wanted:
            db.execute(
                delete(RolePermission).where(
                    RolePermission.role_id == role, RolePermission.permission_id.in_(current - wanted)
                )
            )
    assigned = {(row[0], row[1]) for row in db.execute(select(UserRole.user_id, UserRole.role_id))}
    for user_id, role in db.execute(select(User.id, User.role)):
        if (user_id, role) not in assigned and role in roles:
            db.add(UserRole(user_id=user_id, role_id=role))
    db.flush()


def effective(db, user):
    """Roles and permissions of a user: the primary role plus any additional assigned roles."""
    roles = {user.role} | set(db.scalars(select(UserRole.role_id).where(UserRole.user_id == user.id)))
    return roles, set(db.scalars(select(RolePermission.permission_id).where(RolePermission.role_id.in_(roles))))


def set_roles(db, user, extra):
    wanted = {user.role} | set(extra)
    current = set(db.scalars(select(UserRole.role_id).where(UserRole.user_id == user.id)))
    if current - wanted:
        db.execute(delete(UserRole).where(UserRole.user_id == user.id, UserRole.role_id.in_(current - wanted)))
    for role in wanted - current:
        db.add(UserRole(user_id=user.id, role_id=role))
    db.flush()
    return sorted(wanted)


def _get_or_create(db, model, name, **values):
    name = (name or "").strip()
    if not name:
        return None
    row = db.scalar(select(model).where(model.name == name))
    if row:
        return row
    try:
        with db.begin_nested():
            row = model(name=name, **values)
            db.add(row)
            db.flush()
        return row
    except IntegrityError:  # created concurrently
        return db.scalar(select(model).where(model.name == name))


def ensure_department(db, name):
    return _get_or_create(db, Department, name)


def ensure_group(db, name):
    return _get_or_create(db, EndpointGroup, name)


def set_groups(db, endpoint, names):
    """Replace the group memberships of a device. The first name becomes the primary label."""
    names = list(dict.fromkeys(n.strip() for n in names if n and n.strip()))
    groups = [ensure_group(db, n) for n in names]
    db.execute(delete(EndpointGroupMember).where(EndpointGroupMember.endpoint_id == endpoint.id))
    for group in groups:
        db.add(EndpointGroupMember(group_id=group.id, endpoint_id=endpoint.id))
    endpoint.group = names[0] if names else ""
    db.flush()
    db.refresh(endpoint, ["groups"])
    return names


def version_tuple(value):
    try:
        return tuple(int(part) for part in str(value).split("."))
    except ValueError:
        return (0,)


def note_version(db, version):
    version = (version or "").strip()[:50]
    if not version or db.get(AgentVersion, version):
        return
    try:
        with db.begin_nested():
            db.add(AgentVersion(version=version))
            db.flush()
    except IntegrityError:
        pass


def target_version(db):
    return db.scalar(select(AgentVersion.version).where(AgentVersion.status == "target")) or AGENT_TARGET_DEFAULT


def set_target_version(db, version):
    db.execute(update(AgentVersion).where(AgentVersion.status == "target").values(status="observed"))
    row = db.get(AgentVersion, version)
    if row:
        row.status = "target"
    else:
        db.add(AgentVersion(version=version, status="target"))
    db.flush()


def ensure_target_version(db):
    if not db.scalar(select(AgentVersion.version).where(AgentVersion.status == "target")):
        set_target_version(db, AGENT_TARGET_DEFAULT)


def record_device(db, endpoint, details, is_trusted):
    """Upsert the removable device seen in a connection event. Devices with no identifier are not inventoried."""
    serial = str(details.get("serial") or "").strip()[:200]
    pnp = str(details.get("pnp_device_id") or "").strip()[:300]
    identity = serial or pnp
    if not identity:
        return
    row = db.scalar(
        select(DeviceInventory).where(DeviceInventory.endpoint_id == endpoint.id, DeviceInventory.identity == identity)
    )
    if not row:
        row = DeviceInventory(endpoint_id=endpoint.id, identity=identity, serial=serial, connections=0)
        db.add(row)
    row.pnp_device_id = pnp or row.pnp_device_id or ""
    row.model = str(details.get("model") or row.model or "")[:200]
    row.vendor = str(details.get("vendor") or row.vendor or "")[:200]
    row.device_type = str(details.get("device_type") or row.device_type or "")[:60]
    row.last_seen = now()
    row.connections = (row.connections or 0) + 1
    row.trusted = bool(is_trusted)


def assignment_rows(config):
    """Scope of a policy as rows. Rows of one policy are combined with AND, exactly as rule evaluation does."""
    rows = []
    if config.get("department"):
        rows.append(("department", config["department"]))
    if config.get("group"):
        rows.append(("group", config["group"]))
    rows += [("endpoint", endpoint_id) for endpoint_id in config.get("endpoint_ids") or []]
    return rows or [("all", "")]


def replace_assignments(db, policy_id, version=None, config=None):
    db.execute(delete(PolicyAssignment).where(PolicyAssignment.policy_id == policy_id))
    if config is not None:
        for target_type, target in assignment_rows(config):
            db.add(
                PolicyAssignment(
                    policy_id=policy_id, version=version, target_type=target_type, target=str(target)[:200]
                )
            )
