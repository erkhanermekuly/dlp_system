"""Relational entities of specification section 10: role catalog, departments, device groups,
removable-device inventory, policy assignments, incident links/actions and agent versions.
Existing rows are backfilled so an upgraded installation keeps its history."""

from datetime import datetime, timezone
from uuid import uuid4
from alembic import op
import sqlalchemy as sa

revision = "0007"
down_revision = "0006"
branch_labels = None
depends_on = None

ROLES = {
    "system_admin": [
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
    ],
    "dlp_admin": ["read", "devices", "policies", "publish", "audit", "reports", "export", "integrations"],
    "analyst": ["read", "investigate", "reports", "export", "evidence"],
    "auditor": ["read", "audit", "reports"],
    "manager": ["reports"],
    "endpoint_user": [],
}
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
AGENT_TARGET = "0.2.2"


def uid():
    return str(uuid4())


def upgrade():
    stamp = datetime.now(timezone.utc).isoformat()
    departments = op.create_table(
        "departments",
        sa.Column("id", sa.String(36), nullable=False),
        sa.Column("name", sa.String(200), nullable=False),
        sa.Column("created_at", sa.String(40), nullable=False),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("name"),
    )
    roles = op.create_table(
        "roles",
        sa.Column("id", sa.String(30), nullable=False),
        sa.Column("name", sa.String(100), nullable=False),
        sa.PrimaryKeyConstraint("id"),
    )
    permissions = op.create_table(
        "permissions",
        sa.Column("id", sa.String(30), nullable=False),
        sa.Column("name", sa.String(200), nullable=False),
        sa.PrimaryKeyConstraint("id"),
    )
    role_permissions = op.create_table(
        "role_permissions",
        sa.Column("role_id", sa.String(30), nullable=False),
        sa.Column("permission_id", sa.String(30), nullable=False),
        sa.ForeignKeyConstraint(["role_id"], ["roles.id"]),
        sa.ForeignKeyConstraint(["permission_id"], ["permissions.id"]),
        sa.PrimaryKeyConstraint("role_id", "permission_id"),
    )
    user_roles = op.create_table(
        "user_roles",
        sa.Column("user_id", sa.String(36), nullable=False),
        sa.Column("role_id", sa.String(30), nullable=False),
        sa.ForeignKeyConstraint(["user_id"], ["users.id"]),
        sa.ForeignKeyConstraint(["role_id"], ["roles.id"]),
        sa.PrimaryKeyConstraint("user_id", "role_id"),
    )
    groups = op.create_table(
        "endpoint_groups",
        sa.Column("id", sa.String(36), nullable=False),
        sa.Column("name", sa.String(200), nullable=False),
        sa.Column("description", sa.Text(), nullable=False),
        sa.Column("created_at", sa.String(40), nullable=False),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("name"),
    )
    members = op.create_table(
        "endpoint_group_members",
        sa.Column("group_id", sa.String(36), nullable=False),
        sa.Column("endpoint_id", sa.String(36), nullable=False),
        sa.ForeignKeyConstraint(["group_id"], ["endpoint_groups.id"]),
        sa.ForeignKeyConstraint(["endpoint_id"], ["endpoints.id"]),
        sa.PrimaryKeyConstraint("group_id", "endpoint_id"),
    )
    op.create_index(
        op.f("ix_endpoint_group_members_endpoint_id"), "endpoint_group_members", ["endpoint_id"], unique=False
    )
    op.create_table(
        "device_inventory",
        sa.Column("id", sa.String(36), nullable=False),
        sa.Column("endpoint_id", sa.String(36), nullable=False),
        sa.Column("identity", sa.String(300), nullable=False),
        sa.Column("serial", sa.String(200), nullable=False),
        sa.Column("model", sa.String(200), nullable=False),
        sa.Column("vendor", sa.String(200), nullable=False),
        sa.Column("pnp_device_id", sa.String(300), nullable=False),
        sa.Column("device_type", sa.String(60), nullable=False),
        sa.Column("first_seen", sa.String(40), nullable=False),
        sa.Column("last_seen", sa.String(40), nullable=False),
        sa.Column("connections", sa.Integer(), nullable=False),
        sa.Column("trusted", sa.Boolean(), nullable=False),
        sa.ForeignKeyConstraint(["endpoint_id"], ["endpoints.id"]),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("endpoint_id", "identity"),
    )
    op.create_index(op.f("ix_device_inventory_endpoint_id"), "device_inventory", ["endpoint_id"], unique=False)
    op.create_index(op.f("ix_device_inventory_serial"), "device_inventory", ["serial"], unique=False)
    assignments = op.create_table(
        "policy_assignments",
        sa.Column("id", sa.String(36), nullable=False),
        sa.Column("policy_id", sa.String(36), nullable=False),
        sa.Column("version", sa.Integer(), nullable=False),
        sa.Column("target_type", sa.String(20), nullable=False),
        sa.Column("target", sa.String(200), nullable=False),
        sa.Column("created_at", sa.String(40), nullable=False),
        sa.ForeignKeyConstraint(["policy_id"], ["policies.id"]),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index(op.f("ix_policy_assignments_policy_id"), "policy_assignments", ["policy_id"], unique=False)
    incident_events = op.create_table(
        "incident_events",
        sa.Column("incident_id", sa.String(36), nullable=False),
        sa.Column("event_id", sa.String(36), nullable=False),
        sa.ForeignKeyConstraint(["incident_id"], ["incidents.id"]),
        sa.ForeignKeyConstraint(["event_id"], ["dlp_events.id"]),
        sa.PrimaryKeyConstraint("incident_id", "event_id"),
    )
    op.create_index(op.f("ix_incident_events_event_id"), "incident_events", ["event_id"], unique=False)
    incident_actions = op.create_table(
        "incident_actions",
        sa.Column("id", sa.String(36), nullable=False),
        sa.Column("incident_id", sa.String(36), nullable=False),
        sa.Column("at", sa.String(40), nullable=False),
        sa.Column("actor", sa.String(200), nullable=False),
        sa.Column("status", sa.String(30), nullable=False),
        sa.Column("comment", sa.Text(), nullable=False),
        sa.Column("resolution", sa.Text(), nullable=False),
        sa.Column("assignee", sa.String(200), nullable=False),
        sa.ForeignKeyConstraint(["incident_id"], ["incidents.id"]),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index(op.f("ix_incident_actions_incident_id"), "incident_actions", ["incident_id"], unique=False)
    agent_versions = op.create_table(
        "agent_versions",
        sa.Column("version", sa.String(50), nullable=False),
        sa.Column("status", sa.String(20), nullable=False),
        sa.Column("first_seen", sa.String(40), nullable=False),
        sa.Column("notes", sa.Text(), nullable=False),
        sa.PrimaryKeyConstraint("version"),
    )
    op.add_column("endpoints", sa.Column("registered", sa.Boolean(), nullable=False, server_default=sa.true()))
    op.add_column("trusted_devices", sa.Column("group", sa.String(200), nullable=False, server_default=""))

    # ---- backfill from the existing installation ----
    bind = op.get_bind()
    users = sa.table("users", sa.column("id"), sa.column("role"), sa.column("department"))
    endpoints = sa.table(
        "endpoints", sa.column("id"), sa.column("department"), sa.column("group"), sa.column("agent_version")
    )
    tokens = sa.table("enrollment_tokens", sa.column("department"), sa.column("group"))
    trusted = sa.table("trusted_devices", sa.column("department"))
    incidents = sa.table("incidents", sa.column("id"), sa.column("event_ids", sa.JSON), sa.column("history", sa.JSON))
    events = sa.table("dlp_events", sa.column("id"))
    publications = sa.table(
        "policy_publications",
        sa.column("policy_id"),
        sa.column("version"),
        sa.column("config", sa.JSON),
        sa.column("enabled"),
    )
    releases = sa.table("agent_releases", sa.column("version"))

    all_permissions = sorted({p for granted in ROLES.values() for p in granted})
    op.bulk_insert(permissions, [{"id": p, "name": PERMISSION_NAMES[p]} for p in all_permissions])
    op.bulk_insert(roles, [{"id": r, "name": ROLE_NAMES[r]} for r in ROLES])
    op.bulk_insert(
        role_permissions, [{"role_id": r, "permission_id": p} for r, granted in ROLES.items() for p in granted]
    )
    people = list(bind.execute(sa.select(users.c.id, users.c.role, users.c.department)))
    op.bulk_insert(user_roles, [{"user_id": row.id, "role_id": row.role} for row in people if row.role in ROLES])

    device_rows = list(
        bind.execute(sa.select(endpoints.c.id, endpoints.c.department, endpoints.c.group, endpoints.c.agent_version))
    )
    token_rows = list(bind.execute(sa.select(tokens.c.department, tokens.c.group)))
    names = (
        {(row.department or "").strip() for row in people}
        | {(row.department or "").strip() for row in device_rows}
        | {(row.department or "").strip() for row in token_rows}
    )
    names |= {(row.department or "").strip() for row in bind.execute(sa.select(trusted.c.department))}
    op.bulk_insert(departments, [{"id": uid(), "name": name, "created_at": stamp} for name in sorted(names) if name])

    group_ids = {
        name: uid()
        for name in sorted(
            {(row.group or "").strip() for row in device_rows} | {(row.group or "").strip() for row in token_rows}
        )
        if name
    }
    op.bulk_insert(
        groups,
        [
            {"id": group_id, "name": name, "description": "", "created_at": stamp}
            for name, group_id in group_ids.items()
        ],
    )
    op.bulk_insert(
        members,
        [
            {"group_id": group_ids[(row.group or "").strip()], "endpoint_id": row.id}
            for row in device_rows
            if (row.group or "").strip() in group_ids
        ],
    )

    link_rows, action_rows = [], []
    for incident in bind.execute(sa.select(incidents.c.id, incidents.c.event_ids, incidents.c.history)):
        wanted = sorted({str(e) for e in (incident.event_ids or []) if e})
        for start in range(0, len(wanted), 500):
            chunk = wanted[start : start + 500]
            present = {row.id for row in bind.execute(sa.select(events.c.id).where(events.c.id.in_(chunk)))}
            link_rows += [
                {"incident_id": incident.id, "event_id": event_id} for event_id in chunk if event_id in present
            ]
        for step in incident.history or []:
            if isinstance(step, dict):
                action_rows.append(
                    {
                        "id": uid(),
                        "incident_id": incident.id,
                        "at": str(step.get("at") or stamp)[:40],
                        "actor": str(step.get("actor") or "system")[:200],
                        "status": str(step.get("status") or "new")[:30],
                        "comment": str(step.get("comment") or ""),
                        "resolution": str(step.get("resolution") or ""),
                        "assignee": str(step.get("assignee") or "")[:200],
                    }
                )
    for start in range(0, len(link_rows), 1000):
        op.bulk_insert(incident_events, link_rows[start : start + 1000])
    for start in range(0, len(action_rows), 1000):
        op.bulk_insert(incident_actions, action_rows[start : start + 1000])

    scope_rows = []
    for publication in bind.execute(
        sa.select(publications.c.policy_id, publications.c.version, publications.c.config).where(
            publications.c.enabled == sa.true()
        )
    ):
        config = publication.config or {}
        targets = ([("department", config["department"])] if config.get("department") else []) + (
            [("group", config["group"])] if config.get("group") else []
        )
        targets += [("endpoint", endpoint_id) for endpoint_id in config.get("endpoint_ids") or []]
        scope_rows += [
            {
                "id": uid(),
                "policy_id": publication.policy_id,
                "version": publication.version,
                "target_type": kind,
                "target": str(target)[:200],
                "created_at": stamp,
            }
            for kind, target in (targets or [("all", "")])
        ]
    op.bulk_insert(assignments, scope_rows)

    versions = {(row.agent_version or "").strip() for row in device_rows} | {
        (row.version or "").strip() for row in bind.execute(sa.select(releases.c.version))
    }
    versions.discard("")
    versions.add(AGENT_TARGET)
    op.bulk_insert(
        agent_versions,
        [
            {"version": v, "status": "target" if v == AGENT_TARGET else "observed", "first_seen": stamp, "notes": ""}
            for v in sorted(versions)
        ],
    )


def downgrade():
    with op.batch_alter_table("trusted_devices") as batch:
        batch.drop_column("group")
    with op.batch_alter_table("endpoints") as batch:
        batch.drop_column("registered")
    op.drop_table("agent_versions")
    op.drop_index(op.f("ix_incident_actions_incident_id"), table_name="incident_actions")
    op.drop_table("incident_actions")
    op.drop_index(op.f("ix_incident_events_event_id"), table_name="incident_events")
    op.drop_table("incident_events")
    op.drop_index(op.f("ix_policy_assignments_policy_id"), table_name="policy_assignments")
    op.drop_table("policy_assignments")
    op.drop_index(op.f("ix_device_inventory_serial"), table_name="device_inventory")
    op.drop_index(op.f("ix_device_inventory_endpoint_id"), table_name="device_inventory")
    op.drop_table("device_inventory")
    op.drop_index(op.f("ix_endpoint_group_members_endpoint_id"), table_name="endpoint_group_members")
    op.drop_table("endpoint_group_members")
    op.drop_table("endpoint_groups")
    op.drop_table("user_roles")
    op.drop_table("role_permissions")
    op.drop_table("permissions")
    op.drop_table("roles")
    op.drop_table("departments")
