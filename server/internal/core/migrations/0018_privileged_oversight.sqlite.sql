-- PV-06: the emergency account, whose every action is told to the head of information security.
ALTER TABLE users ADD COLUMN emergency BOOLEAN NOT NULL DEFAULT 0;

-- PV-03: direct access to the database past the server. On SQLite the database is a file of the account that runs
-- the server, so the table stays empty; it exists so the console and the reports read the same structure.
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
	audited BOOLEAN NOT NULL DEFAULT 0
);
CREATE INDEX ix_db_access_log_observed ON db_access_log (observed_at);
CREATE INDEX ix_db_access_log_audited ON db_access_log (audited);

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
