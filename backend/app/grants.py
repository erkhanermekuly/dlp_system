"""Run with migration-owner credentials after Alembic, before starting the runtime API."""

import os
from sqlalchemy import text
from .database import engine, Base

password = os.environ["DLP_DB_PASSWORD"]
with engine.begin() as db:
    db.execute(text("SELECT set_config('dlp.runtime_password', :password, true)"), {"password": password})
    db.execute(text("""DO $$ BEGIN
        IF EXISTS(SELECT 1 FROM pg_roles WHERE rolname='dlp_runtime') THEN
            EXECUTE format('ALTER ROLE dlp_runtime PASSWORD %L',current_setting('dlp.runtime_password'));
        ELSE
            EXECUTE format('CREATE ROLE dlp_runtime LOGIN PASSWORD %L',current_setting('dlp.runtime_password'));
        END IF;
    END $$"""))
    db.execute(text("GRANT USAGE ON SCHEMA public TO dlp_runtime"))
    db.execute(text("REVOKE CREATE ON SCHEMA public FROM PUBLIC"))
    for table in Base.metadata.sorted_tables:
        name = engine.dialect.identifier_preparer.quote(table.name)
        privileges = (
            "SELECT, INSERT" if table.name in ("audit_log", "audit_seals") else "SELECT, INSERT, UPDATE, DELETE"
        )
        db.exec_driver_sql("GRANT " + privileges + " ON TABLE " + name + " TO dlp_runtime")
    db.execute(text("GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO dlp_runtime"))
print("Runtime grants applied: audit tables append-only; schema remains owned by migration role.")
