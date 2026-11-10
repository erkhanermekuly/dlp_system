"""The local SQLite database is copied before a schema upgrade."""

import sqlite3

from alembic.script import ScriptDirectory
from sqlalchemy import create_engine

from app.migrate import backup_sqlite_before_upgrade, configuration

CONFIG = configuration()


def database_at(path, revision):
    with sqlite3.connect(path) as db:
        db.execute("create table alembic_version (version_num varchar(32) not null)")
        db.execute("insert into alembic_version values (?)", (revision,))
        db.execute("create table users (username text)")
        db.execute("insert into users values ('kept')")
    return create_engine("sqlite:///" + path.as_posix())


def test_older_schema_is_copied_before_upgrade(tmp_path):
    engine = database_at(tmp_path / "local.db", "0006")
    copy = backup_sqlite_before_upgrade(CONFIG, engine)
    engine.dispose()
    assert copy is not None and copy.parent == tmp_path / "backups" and copy.name.startswith("local-schema-0006-")
    with sqlite3.connect(copy) as db:
        assert db.execute("select username from users").fetchall() == [("kept",)]
        assert db.execute("select version_num from alembic_version").fetchone() == ("0006",)


def test_current_schema_and_missing_database_are_not_copied(tmp_path):
    head = ScriptDirectory.from_config(CONFIG).get_current_head()
    engine = database_at(tmp_path / "current.db", head)
    assert backup_sqlite_before_upgrade(CONFIG, engine) is None
    engine.dispose()
    assert (
        backup_sqlite_before_upgrade(CONFIG, create_engine("sqlite:///" + (tmp_path / "absent.db").as_posix())) is None
    )
    assert not (tmp_path / "backups").exists()
