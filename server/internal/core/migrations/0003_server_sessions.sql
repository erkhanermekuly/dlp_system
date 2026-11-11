-- Recording of administrators' sessions on protected servers (specification 7.17): the servers, the list of
-- privileged accounts, the sessions with their screen pictures, window journal and terminal output, and the log
-- of who opened a recording and why. Timestamps are UTC text; an empty text means "not yet".
CREATE TABLE session_servers (
	endpoint_id VARCHAR(36) NOT NULL PRIMARY KEY REFERENCES endpoints (id),
	comment TEXT NOT NULL,
	added_by VARCHAR(100) NOT NULL,
	added_at VARCHAR(40) NOT NULL
);

CREATE TABLE privileged_accounts (
	id VARCHAR(36) NOT NULL PRIMARY KEY,
	account VARCHAR(200) NOT NULL UNIQUE,
	name VARCHAR(200) NOT NULL,
	comment TEXT NOT NULL,
	added_by VARCHAR(100) NOT NULL,
	added_at VARCHAR(40) NOT NULL
);

CREATE TABLE admin_sessions (
	id VARCHAR(36) NOT NULL PRIMARY KEY,
	number VARCHAR(40) NOT NULL UNIQUE,
	endpoint_id VARCHAR(36) NOT NULL REFERENCES endpoints (id),
	username VARCHAR(200) NOT NULL,
	account VARCHAR(200) NOT NULL,
	privileged BOOLEAN NOT NULL,
	protocol VARCHAR(20) NOT NULL,
	client_address VARCHAR(100) NOT NULL,
	client_name VARCHAR(200) NOT NULL,
	started_at VARCHAR(40) NOT NULL,
	ended_at VARCHAR(40) NOT NULL,
	end_reason VARCHAR(30) NOT NULL,
	last_seen VARCHAR(40) NOT NULL,
	status VARCHAR(20) NOT NULL,
	frames INTEGER NOT NULL,
	terminal_parts INTEGER NOT NULL,
	bytes BIGINT NOT NULL,
	terminal_width INTEGER NOT NULL,
	terminal_height INTEGER NOT NULL,
	incident_id VARCHAR(36),
	purged_at VARCHAR(40) NOT NULL
);

CREATE INDEX ix_admin_sessions_started ON admin_sessions (started_at);
CREATE INDEX ix_admin_sessions_status ON admin_sessions (status);

CREATE TABLE admin_session_frames (
	id VARCHAR(36) NOT NULL PRIMARY KEY,
	session_id VARCHAR(36) NOT NULL REFERENCES admin_sessions (id),
	captured_at VARCHAR(40) NOT NULL,
	trigger_kind VARCHAR(20) NOT NULL,
	monitor INTEGER NOT NULL,
	process VARCHAR(200) NOT NULL,
	window_title VARCHAR(300) NOT NULL,
	width INTEGER NOT NULL,
	height INTEGER NOT NULL,
	size INTEGER NOT NULL,
	sha256 VARCHAR(64) NOT NULL,
	storage_key VARCHAR(200) NOT NULL
);

CREATE INDEX ix_admin_session_frames_time ON admin_session_frames (session_id, captured_at);

CREATE TABLE admin_session_activity (
	id VARCHAR(36) NOT NULL PRIMARY KEY,
	session_id VARCHAR(36) NOT NULL REFERENCES admin_sessions (id),
	at VARCHAR(40) NOT NULL,
	kind VARCHAR(20) NOT NULL,
	process VARCHAR(200) NOT NULL,
	title VARCHAR(300) NOT NULL
);

CREATE INDEX ix_admin_session_activity_time ON admin_session_activity (session_id, at);

CREATE TABLE admin_session_terminal (
	session_id VARCHAR(36) NOT NULL REFERENCES admin_sessions (id),
	seq INTEGER NOT NULL,
	started_at VARCHAR(40) NOT NULL,
	duration_ms INTEGER NOT NULL,
	width INTEGER NOT NULL,
	height INTEGER NOT NULL,
	events INTEGER NOT NULL,
	size INTEGER NOT NULL,
	sha256 VARCHAR(64) NOT NULL,
	storage_key VARCHAR(200) NOT NULL,
	PRIMARY KEY (session_id, seq)
);

CREATE TABLE admin_session_access_log (
	id VARCHAR(36) NOT NULL PRIMARY KEY,
	session_id VARCHAR(36) NOT NULL REFERENCES admin_sessions (id),
	viewer VARCHAR(100) NOT NULL,
	reason TEXT NOT NULL,
	opened_at VARCHAR(40) NOT NULL,
	items_viewed INTEGER NOT NULL
);

CREATE INDEX ix_admin_session_access_log_session ON admin_session_access_log (session_id);
