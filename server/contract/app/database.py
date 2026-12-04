import os
from contextlib import contextmanager
from datetime import datetime, timezone
from uuid import uuid4
from sqlalchemy import (
    create_engine,
    String,
    Text,
    Integer,
    Boolean,
    JSON,
    ForeignKey,
    UniqueConstraint,
    event,
    LargeBinary,
)
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, sessionmaker, relationship


def now():
    return datetime.now(timezone.utc).isoformat()


def uid():
    return str(uuid4())


class Base(DeclarativeBase):
    pass


engine = create_engine(
    os.getenv("DATABASE_URL", "sqlite:///./dlp.db"),
    hide_parameters=True,
    **(
        {"connect_args": {"check_same_thread": False}}
        if os.getenv("DATABASE_URL", "sqlite:").startswith("sqlite:")
        else {}
    ),
)
Session = sessionmaker(engine, expire_on_commit=False)
if engine.dialect.name == "sqlite":

    @event.listens_for(engine, "connect")
    def sqlite_options(connection, _):
        connection.execute("PRAGMA foreign_keys=ON")
        connection.execute("PRAGMA busy_timeout=10000")


@contextmanager
def write_session():
    """Queue SQLite fixture edits alongside the server's immediate transactions."""
    with Session() as session:
        if engine.dialect.name == "sqlite":
            session.connection().exec_driver_sql("BEGIN IMMEDIATE")
        yield session


class User(Base):
    __tablename__ = "users"
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=uid)
    username: Mapped[str] = mapped_column(String(100), unique=True)
    name: Mapped[str] = mapped_column(String(200))
    password: Mapped[str] = mapped_column(Text)
    role: Mapped[str] = mapped_column(String(30))
    department: Mapped[str] = mapped_column(String(200), default="")
    enabled: Mapped[bool] = mapped_column(Boolean, default=True)
    failures: Mapped[int] = mapped_column(Integer, default=0)
    locked_until: Mapped[int] = mapped_column(Integer, default=0)
    mfa_secret: Mapped[str] = mapped_column(Text, default="")
    mfa_enabled: Mapped[bool] = mapped_column(Boolean, default=False)
    last_totp: Mapped[int] = mapped_column(Integer, default=0)


class Enrollment(Base):
    __tablename__ = "enrollment_tokens"
    token_hash: Mapped[str] = mapped_column(String(64), primary_key=True)
    department: Mapped[str] = mapped_column(String(200))
    group: Mapped[str] = mapped_column(String(200), default="Общая")
    expires: Mapped[int] = mapped_column(Integer)
    used: Mapped[bool] = mapped_column(Boolean, default=False)
    # A token for mass installation registers max_uses computers; uses counts the registrations made with it.
    id: Mapped[str] = mapped_column(String(36), default="")
    max_uses: Mapped[int] = mapped_column(Integer, default=1)
    uses: Mapped[int] = mapped_column(Integer, default=0)
    created_at: Mapped[str] = mapped_column(String(40), default="")
    created_by: Mapped[str] = mapped_column(String(100), default="")
    revoked_at: Mapped[str] = mapped_column(String(40), default="")


class Endpoint(Base):
    __tablename__ = "endpoints"
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=uid)
    hostname: Mapped[str] = mapped_column(String(200), index=True)
    username: Mapped[str] = mapped_column(String(200), default="")
    ip: Mapped[str] = mapped_column(String(100), default="")
    os: Mapped[str] = mapped_column(String(200), default="")
    agent_version: Mapped[str] = mapped_column(String(50), default="")
    department: Mapped[str] = mapped_column(String(200), index=True)
    group: Mapped[str] = mapped_column(String(200), default="Общая")
    enrolled_at: Mapped[str] = mapped_column(String(40), default=now)
    last_seen: Mapped[str] = mapped_column(String(40), default=now)
    enabled: Mapped[bool] = mapped_column(Boolean, default=True)
    token_hash: Mapped[str] = mapped_column(String(64), unique=True)
    policy_state: Mapped[dict] = mapped_column(JSON, default=dict)
    capabilities: Mapped[list] = mapped_column(JSON, default=list)
    # False after an administrator revokes the registration: the agent must enroll again.
    registered: Mapped[bool] = mapped_column(Boolean, default=True)
    # Last update report of the agent on this device: {version, status, message, at}.
    update_state: Mapped[dict | None] = mapped_column(JSON, nullable=True)
    # The latest event the agent itself sent: its type, its own time and when the server received it.
    last_event_type: Mapped[str] = mapped_column(String(100), default="")
    last_event_at: Mapped[str] = mapped_column(String(40), default="")
    last_event_received: Mapped[str] = mapped_column(String(40), default="")
    groups = relationship(
        "EndpointGroup", secondary="endpoint_group_members", lazy="selectin", order_by="EndpointGroup.name"
    )


class Policy(Base):
    __tablename__ = "policies"
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=uid)
    name: Mapped[str] = mapped_column(String(200))
    status: Mapped[str] = mapped_column(String(30), default="draft")
    version: Mapped[int] = mapped_column(Integer, default=1)
    config: Mapped[dict] = mapped_column(JSON)
    updated_at: Mapped[str] = mapped_column(String(40), default=now)


class Event(Base):
    __tablename__ = "dlp_events"
    id: Mapped[str] = mapped_column(String(36), primary_key=True)
    endpoint_id: Mapped[str] = mapped_column(ForeignKey("endpoints.id"), index=True)
    event_type: Mapped[str] = mapped_column(String(100), index=True)
    occurred_at: Mapped[str] = mapped_column(String(40), index=True)
    received_at: Mapped[str] = mapped_column(String(40), default=now)
    username: Mapped[str] = mapped_column(String(200), default="")
    severity: Mapped[str] = mapped_column(String(20), default="low")
    outcome: Mapped[str] = mapped_column(String(40), default="audit")
    details: Mapped[dict] = mapped_column(JSON)
    matches: Mapped[list] = mapped_column(JSON, default=list)


class Incident(Base):
    __tablename__ = "incidents"
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=uid)
    number: Mapped[str] = mapped_column(String(40), unique=True)
    title: Mapped[str] = mapped_column(String(200))
    endpoint_id: Mapped[str] = mapped_column(ForeignKey("endpoints.id"), index=True)
    policy_id: Mapped[str] = mapped_column(ForeignKey("policies.id"))
    severity: Mapped[str] = mapped_column(String(20), index=True)
    status: Mapped[str] = mapped_column(String(30), default="new", index=True)
    assignee: Mapped[str] = mapped_column(String(200), default="")
    created_at: Mapped[str] = mapped_column(String(40), default=now)
    updated_at: Mapped[str] = mapped_column(String(40), default=now)
    resolution: Mapped[str] = mapped_column(Text, default="")
    event_ids: Mapped[list] = mapped_column(JSON, default=list)
    history: Mapped[list] = mapped_column(JSON, default=list)


class Audit(Base):
    __tablename__ = "audit_log"
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=uid)
    created_at: Mapped[str] = mapped_column(String(40), default=now, index=True)
    actor: Mapped[str] = mapped_column(String(200))
    action: Mapped[str] = mapped_column(String(100))
    target: Mapped[str] = mapped_column(String(200), default="")
    details: Mapped[dict] = mapped_column(JSON, default=dict)


class Publication(Base):
    __tablename__ = "policy_publications"
    policy_id: Mapped[str] = mapped_column(ForeignKey("policies.id"), primary_key=True)
    version: Mapped[int] = mapped_column(Integer)
    config: Mapped[dict] = mapped_column(JSON)
    enabled: Mapped[bool] = mapped_column(Boolean, default=True)
    published_at: Mapped[str] = mapped_column(String(40), default=now)
    author: Mapped[str] = mapped_column(String(100))


class TrustedDevice(Base):
    __tablename__ = "trusted_devices"
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=uid)
    serial: Mapped[str] = mapped_column(String(200), unique=True)
    name: Mapped[str] = mapped_column(String(200))
    department: Mapped[str] = mapped_column(String(200), default="")
    expires_at: Mapped[str] = mapped_column(String(40))
    approved_by: Mapped[str] = mapped_column(String(100))
    reason: Mapped[str] = mapped_column(Text)
    enabled: Mapped[bool] = mapped_column(Boolean, default=True)
    # Optional device-group scope: «разрешены только утверждённые устройства конкретной группы».
    group: Mapped[str] = mapped_column(String(200), default="")


class Evidence(Base):
    __tablename__ = "evidence"
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=uid)
    incident_id: Mapped[str] = mapped_column(ForeignKey("incidents.id"), index=True)
    filename: Mapped[str] = mapped_column(String(200))
    sha256: Mapped[str] = mapped_column(String(64))
    size: Mapped[int] = mapped_column(Integer)
    encrypted: Mapped[bytes] = mapped_column(LargeBinary)
    created_at: Mapped[str] = mapped_column(String(40), default=now)
    author: Mapped[str] = mapped_column(String(100))
    legal_hold: Mapped[bool] = mapped_column(Boolean, default=False)


class Notification(Base):
    __tablename__ = "notifications"
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=uid)
    incident_id: Mapped[str] = mapped_column(ForeignKey("incidents.id"), index=True)
    title: Mapped[str] = mapped_column(String(200))
    severity: Mapped[str] = mapped_column(String(20))
    created_at: Mapped[str] = mapped_column(String(40), default=now)


class OperationalAlert(Base):
    __tablename__ = "operational_alerts"
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=uid)
    key: Mapped[str] = mapped_column(String(200), unique=True)
    kind: Mapped[str] = mapped_column(String(60), index=True)
    severity: Mapped[str] = mapped_column(String(20))
    title: Mapped[str] = mapped_column(String(250))
    endpoint_id: Mapped[str | None] = mapped_column(ForeignKey("endpoints.id"), nullable=True)
    incident_id: Mapped[str | None] = mapped_column(ForeignKey("incidents.id"), nullable=True)
    status: Mapped[str] = mapped_column(String(30), default="open", index=True)
    first_seen: Mapped[str] = mapped_column(String(40), default=now)
    last_seen: Mapped[str] = mapped_column(String(40), default=now)
    resolved_at: Mapped[str | None] = mapped_column(String(40), nullable=True)
    episodes: Mapped[int] = mapped_column(Integer, default=1)
    details: Mapped[dict] = mapped_column(JSON, default=dict)
    history: Mapped[list] = mapped_column(JSON, default=list)


# ---- Relational entities of specification section 10 (migration 0007) ----


class Role(Base):
    __tablename__ = "roles"
    id: Mapped[str] = mapped_column(String(30), primary_key=True)
    name: Mapped[str] = mapped_column(String(100))


class Permission(Base):
    __tablename__ = "permissions"
    id: Mapped[str] = mapped_column(String(30), primary_key=True)
    name: Mapped[str] = mapped_column(String(200))


class RolePermission(Base):
    __tablename__ = "role_permissions"
    role_id: Mapped[str] = mapped_column(ForeignKey("roles.id"), primary_key=True)
    permission_id: Mapped[str] = mapped_column(ForeignKey("permissions.id"), primary_key=True)


class UserRole(Base):
    __tablename__ = "user_roles"
    user_id: Mapped[str] = mapped_column(ForeignKey("users.id"), primary_key=True)
    role_id: Mapped[str] = mapped_column(ForeignKey("roles.id"), primary_key=True)


class EndpointGroup(Base):
    __tablename__ = "endpoint_groups"
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=uid)
    name: Mapped[str] = mapped_column(String(200), unique=True)
    description: Mapped[str] = mapped_column(Text, default="")
    created_at: Mapped[str] = mapped_column(String(40), default=now)


class EndpointGroupMember(Base):
    __tablename__ = "endpoint_group_members"
    group_id: Mapped[str] = mapped_column(ForeignKey("endpoint_groups.id"), primary_key=True)
    endpoint_id: Mapped[str] = mapped_column(ForeignKey("endpoints.id"), primary_key=True, index=True)


class DeviceInventory(Base):
    """Removable devices observed on endpoints. Identity is the serial, or the PnP ID when no serial is readable."""

    __tablename__ = "device_inventory"
    __table_args__ = (UniqueConstraint("endpoint_id", "identity"),)
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=uid)
    endpoint_id: Mapped[str] = mapped_column(ForeignKey("endpoints.id"), index=True)
    identity: Mapped[str] = mapped_column(String(300))
    serial: Mapped[str] = mapped_column(String(200), default="", index=True)
    model: Mapped[str] = mapped_column(String(200), default="")
    vendor: Mapped[str] = mapped_column(String(200), default="")
    pnp_device_id: Mapped[str] = mapped_column(String(300), default="")
    device_type: Mapped[str] = mapped_column(String(60), default="")
    first_seen: Mapped[str] = mapped_column(String(40), default=now)
    last_seen: Mapped[str] = mapped_column(String(40), default=now)
    connections: Mapped[int] = mapped_column(Integer, default=1)
    trusted: Mapped[bool] = mapped_column(Boolean, default=False)


class PolicyAssignment(Base):
    """Scope of the published policy version, one row per target."""

    __tablename__ = "policy_assignments"
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=uid)
    policy_id: Mapped[str] = mapped_column(ForeignKey("policies.id"), index=True)
    version: Mapped[int] = mapped_column(Integer)
    target_type: Mapped[str] = mapped_column(String(20))  # all | department | group | endpoint
    target: Mapped[str] = mapped_column(String(200), default="")
    created_at: Mapped[str] = mapped_column(String(40), default=now)


class IncidentEvent(Base):
    __tablename__ = "incident_events"
    incident_id: Mapped[str] = mapped_column(ForeignKey("incidents.id"), primary_key=True)
    event_id: Mapped[str] = mapped_column(ForeignKey("dlp_events.id"), primary_key=True, index=True)


class IncidentAction(Base):
    __tablename__ = "incident_actions"
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=uid)
    incident_id: Mapped[str] = mapped_column(ForeignKey("incidents.id"), index=True)
    at: Mapped[str] = mapped_column(String(40), default=now)
    actor: Mapped[str] = mapped_column(String(200))
    status: Mapped[str] = mapped_column(String(30))
    comment: Mapped[str] = mapped_column(Text, default="")
    resolution: Mapped[str] = mapped_column(Text, default="")
    assignee: Mapped[str] = mapped_column(String(200), default="")


class AgentVersion(Base):
    """Agent versions seen or released. Exactly one row may be the `target`; older ones count as outdated."""

    __tablename__ = "agent_versions"
    version: Mapped[str] = mapped_column(String(50), primary_key=True)
    status: Mapped[str] = mapped_column(String(20), default="observed")  # target | observed | retired
    first_seen: Mapped[str] = mapped_column(String(40), default=now)
    notes: Mapped[str] = mapped_column(Text, default="")
