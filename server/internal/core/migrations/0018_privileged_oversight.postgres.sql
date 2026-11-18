-- PV-06: the emergency account, whose every action is told to the head of information security.
ALTER TABLE users ADD COLUMN emergency BOOLEAN NOT NULL DEFAULT FALSE;

-- PV-03: direct access to the database past the server. Changes of the tables of events, evidence and the audit log
-- made by any session that is not the server (application_name «dlp-server») are written here by triggers, once per
-- transaction, table and operation; changes of the structure by an event trigger (when the migrating role is a
-- superuser); sessions and their queries, reads included, by the server watching pg_stat_activity. The server turns
-- every row into a sealed audit record and an alarm.
CREATE TABLE db_access_log (
	id VARCHAR(36) NOT NULL PRIMARY KEY,
	observed_at VARCHAR(40) NOT NULL,
	kind VARCHAR(20) NOT NULL,
	operation VARCHAR(40) NOT NULL,
	object VARCHAR(200) NOT NULL,
	role VARCHAR(200) NOT NULL,
	client_address VARCHAR(100) NOT NULL,
	application VARCHAR(200) NOT NULL,
	query TEXT NOT NULL,
	session_key VARCHAR(200) NOT NULL,
	audited BOOLEAN NOT NULL DEFAULT FALSE
);
CREATE INDEX ix_db_access_log_observed ON db_access_log (observed_at);
CREATE INDEX ix_db_access_log_audited ON db_access_log (audited);
CREATE UNIQUE INDEX ux_db_access_log_session_key ON db_access_log (session_key);

CREATE OR REPLACE FUNCTION dlp_access_stamp() RETURNS text LANGUAGE sql STABLE AS $$
	SELECT to_char(clock_timestamp() AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.US"+00:00"')
$$;

-- A change of a month of the partitioned table of events is recorded under the name of the table (its root).
CREATE OR REPLACE FUNCTION dlp_note_direct_access() RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER SET search_path = public AS $$
DECLARE
	watched text := coalesce(pg_partition_root(TG_RELID)::regclass::text, TG_TABLE_NAME);
BEGIN
	IF coalesce(current_setting('application_name', true), '') = 'dlp-server' THEN
		RETURN NULL;
	END IF;
	INSERT INTO db_access_log (id, observed_at, kind, operation, object, role, client_address, application, query, session_key)
	VALUES (gen_random_uuid()::text, dlp_access_stamp(), 'write', TG_OP, watched, session_user,
		coalesce(host(inet_client_addr()), 'local'), left(coalesce(current_setting('application_name', true), ''), 200),
		left(coalesce(current_query(), ''), 4000),
		'write:' || pg_backend_pid() || ':' || txid_current() || ':' || watched || ':' || TG_OP)
	ON CONFLICT (session_key) DO NOTHING;
	RETURN NULL;
END $$;

-- Row triggers on the partitioned table of events are cloned to every month, also to months made later.
DO $$
DECLARE
	watched text;
BEGIN
	FOREACH watched IN ARRAY ARRAY['dlp_events', 'evidence', 'audit_log', 'audit_seals'] LOOP
		EXECUTE format('CREATE TRIGGER dlp_direct_rows AFTER INSERT OR UPDATE OR DELETE ON %I FOR EACH ROW
			WHEN (coalesce(current_setting(''application_name'', true), '''') <> ''dlp-server'') EXECUTE FUNCTION dlp_note_direct_access()', watched);
		EXECUTE format('CREATE TRIGGER dlp_direct_truncate AFTER TRUNCATE ON %I FOR EACH STATEMENT EXECUTE FUNCTION dlp_note_direct_access()', watched);
	END LOOP;
END $$;

CREATE OR REPLACE FUNCTION dlp_note_direct_ddl() RETURNS event_trigger LANGUAGE plpgsql SECURITY DEFINER SET search_path = public AS $$
BEGIN
	IF coalesce(current_setting('application_name', true), '') = 'dlp-server' THEN
		RETURN;
	END IF;
	INSERT INTO db_access_log (id, observed_at, kind, operation, object, role, client_address, application, query, session_key)
	VALUES (gen_random_uuid()::text, dlp_access_stamp(), 'ddl', tg_tag, '', session_user,
		coalesce(host(inet_client_addr()), 'local'), left(coalesce(current_setting('application_name', true), ''), 200),
		left(coalesce(current_query(), ''), 4000), 'ddl:' || pg_backend_pid() || ':' || txid_current() || ':' || tg_tag)
	ON CONFLICT (session_key) DO NOTHING;
END $$;

-- Only a superuser may create an event trigger; without one, changes of the structure are still seen through the
-- sessions that make them (pg_stat_activity).
DO $$
BEGIN
	IF (SELECT rolsuper FROM pg_roles WHERE rolname = current_user) THEN
		EXECUTE 'CREATE EVENT TRIGGER dlp_direct_ddl ON ddl_command_end EXECUTE FUNCTION dlp_note_direct_ddl()';
	END IF;
END $$;

-- PV-05: quarterly reports kept as they were when the quarter ended, sealed with the audit key.
CREATE TABLE report_snapshots (
	id VARCHAR(36) NOT NULL PRIMARY KEY,
	kind VARCHAR(60) NOT NULL,
	period VARCHAR(20) NOT NULL,
	created_at VARCHAR(40) NOT NULL,
	payload JSON NOT NULL,
	seal VARCHAR(64) NOT NULL,
	UNIQUE (kind, period)
);

-- IN-08: what the officer adds to the information for notifying the authorised body of a breach of personal data.
CREATE TABLE breach_notices (
	incident_id VARCHAR(36) NOT NULL PRIMARY KEY REFERENCES incidents (id),
	fields JSON NOT NULL,
	updated_by VARCHAR(200) NOT NULL,
	updated_at VARCHAR(40) NOT NULL
);

-- IN-02: the account an incident is about; the events of one user under one policy within the grouping period are
-- gathered into one incident, from whatever computer they come.
ALTER TABLE incidents ADD COLUMN username VARCHAR(200) NOT NULL DEFAULT '';
CREATE INDEX ix_incidents_policy_username ON incidents (policy_id, username);
