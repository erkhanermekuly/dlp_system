"""Per-device state of the last agent update report; target version moves to the agent shipped with 0.5.0."""

from datetime import datetime, timezone
from alembic import op
import sqlalchemy as sa

revision = "0008"
down_revision = "0007"
branch_labels = None
depends_on = None

PREVIOUS_DEFAULT, SHIPPED = "0.2.2", "0.3.0"


def upgrade():
    op.add_column("endpoints", sa.Column("update_state", sa.JSON(), nullable=True))
    # 0007 seeded 0.2.2 as the target. Move it only if nobody chose another target in the meantime.
    bind = op.get_bind()
    versions = sa.table(
        "agent_versions", sa.column("version"), sa.column("status"), sa.column("first_seen"), sa.column("notes")
    )
    if bind.execute(sa.select(versions.c.version).where(versions.c.status == "target")).scalar() == PREVIOUS_DEFAULT:
        bind.execute(versions.update().where(versions.c.status == "target").values(status="observed"))
        if bind.execute(sa.select(versions.c.version).where(versions.c.version == SHIPPED)).scalar():
            bind.execute(versions.update().where(versions.c.version == SHIPPED).values(status="target"))
        else:
            bind.execute(
                versions.insert().values(
                    version=SHIPPED, status="target", first_seen=datetime.now(timezone.utc).isoformat(), notes=""
                )
            )


def downgrade():
    with op.batch_alter_table("endpoints") as batch:
        batch.drop_column("update_state")
