"""Upgrade new databases and safely adopt the original unversioned v0.1 schema."""

from pathlib import Path
from alembic import command
from alembic.config import Config
from sqlalchemy import inspect
from .database import engine


def migrate():
    config = Config(str(Path(__file__).resolve().parents[2] / "alembic.ini"))
    tables = inspect(engine).get_table_names()
    if "users" in tables and "alembic_version" not in tables:
        # v0.1.0 generated the initial schema with create_all.
        command.stamp(config, "0001")
    command.upgrade(config, "head")


if __name__ == "__main__":
    migrate()
