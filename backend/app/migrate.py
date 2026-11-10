"""Upgrade new databases and safely adopt the original unversioned v0.1 schema."""

import sqlite3
import time
from contextlib import closing
from pathlib import Path

from alembic import command
from alembic.config import Config
from alembic.runtime.migration import MigrationContext
from alembic.script import ScriptDirectory
from sqlalchemy import inspect

from .database import engine

ROOT = Path(__file__).resolve().parents[2]


def configuration():
    """Alembic configuration that works from any current directory (alembic.ini names the scripts relatively)."""
    config = Config(str(ROOT / "alembic.ini"))
    config.set_main_option("script_location", str(ROOT / "backend" / "migrations").replace("%", "%%"))
    return config


def backup_sqlite_before_upgrade(config, database=None):
    """Copy a local SQLite database next to itself before its schema changes; returns the copy or None.

    Only the single-file local database is handled here. PostgreSQL is backed up by the operator
    (deployment/backup.sh, deployment/backup.ps1) before an upgrade.
    """
    database = database or engine
    name = database.url.database
    if database.dialect.name != "sqlite" or not name or name == ":memory:" or not Path(name).exists():
        return None
    with database.connect() as connection:
        current = MigrationContext.configure(connection).get_current_revision()
    if current is None or current == ScriptDirectory.from_config(config).get_current_head():
        return None
    source = Path(name).resolve()
    folder = source.parent / "backups"
    folder.mkdir(exist_ok=True)
    target = folder / f"{source.stem}-schema-{current}-{time.strftime('%Y%m%d-%H%M%S')}.db"
    # The online backup API gives a consistent copy even if another process has the file open.
    with (
        closing(sqlite3.connect(f"file:{source.as_posix()}?mode=ro", uri=True)) as old,
        closing(sqlite3.connect(target)) as new,
    ):
        old.backup(new)
    return target


def migrate():
    config = configuration()
    tables = inspect(engine).get_table_names()
    if "users" in tables and "alembic_version" not in tables:
        # v0.1.0 generated the initial schema with create_all.
        command.stamp(config, "0001")
    copy = backup_sqlite_before_upgrade(config)
    if copy:
        print(f"Database schema will be upgraded; a copy of the previous state: {copy}")
    command.upgrade(config, "head")


if __name__ == "__main__":
    migrate()
