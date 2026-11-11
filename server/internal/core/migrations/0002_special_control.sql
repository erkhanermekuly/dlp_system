-- Special control (specification 7.18): the register of orders, screen recordings, the activity journal
-- and the log of who opened recordings and why. Timestamps are UTC text; an empty text means "not yet".
CREATE TABLE watch_orders (
	id VARCHAR(36) NOT NULL PRIMARY KEY,
	number VARCHAR(40) NOT NULL UNIQUE,
	username VARCHAR(200) NOT NULL,
	endpoint_id VARCHAR(36) REFERENCES endpoints (id),
	incident_id VARCHAR(36),
	extends_id VARCHAR(36) NOT NULL,
	basis VARCHAR(30) NOT NULL,
	reason TEXT NOT NULL,
	days INTEGER NOT NULL,
	interval_seconds INTEGER NOT NULL,
	status VARCHAR(20) NOT NULL,
	requested_by VARCHAR(100) NOT NULL,
	requested_at VARCHAR(40) NOT NULL,
	approver VARCHAR(100) NOT NULL,
	decided_at VARCHAR(40) NOT NULL,
	decision_comment TEXT NOT NULL,
	starts_at VARCHAR(40) NOT NULL,
	expires_at VARCHAR(40) NOT NULL,
	ended_at VARCHAR(40) NOT NULL,
	ended_by VARCHAR(100) NOT NULL,
	outcome TEXT NOT NULL,
	reminded_at VARCHAR(40) NOT NULL,
	purged_at VARCHAR(40) NOT NULL,
	history JSON NOT NULL
);

CREATE INDEX ix_watch_orders_status ON watch_orders (status);

CREATE TABLE session_recordings (
	id VARCHAR(36) NOT NULL PRIMARY KEY,
	order_id VARCHAR(36) NOT NULL REFERENCES watch_orders (id),
	endpoint_id VARCHAR(36) NOT NULL REFERENCES endpoints (id),
	username VARCHAR(200) NOT NULL,
	day VARCHAR(10) NOT NULL,
	started_at VARCHAR(40) NOT NULL,
	ended_at VARCHAR(40) NOT NULL,
	frames INTEGER NOT NULL,
	bytes BIGINT NOT NULL,
	storage VARCHAR(200) NOT NULL,
	UNIQUE (order_id, endpoint_id, username, day)
);

CREATE TABLE recording_frames (
	id VARCHAR(36) NOT NULL PRIMARY KEY,
	recording_id VARCHAR(36) NOT NULL REFERENCES session_recordings (id),
	order_id VARCHAR(36) NOT NULL REFERENCES watch_orders (id),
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

CREATE INDEX ix_recording_frames_order_time ON recording_frames (order_id, captured_at);

CREATE TABLE watch_activity (
	id VARCHAR(36) NOT NULL PRIMARY KEY,
	order_id VARCHAR(36) NOT NULL REFERENCES watch_orders (id),
	endpoint_id VARCHAR(36) NOT NULL REFERENCES endpoints (id),
	username VARCHAR(200) NOT NULL,
	at VARCHAR(40) NOT NULL,
	kind VARCHAR(20) NOT NULL,
	process VARCHAR(200) NOT NULL,
	title VARCHAR(300) NOT NULL
);

CREATE INDEX ix_watch_activity_order_time ON watch_activity (order_id, at);

CREATE TABLE recording_access_log (
	id VARCHAR(36) NOT NULL PRIMARY KEY,
	order_id VARCHAR(36) NOT NULL REFERENCES watch_orders (id),
	viewer VARCHAR(100) NOT NULL,
	reason TEXT NOT NULL,
	opened_at VARCHAR(40) NOT NULL,
	frames_viewed INTEGER NOT NULL
);

CREATE INDEX ix_recording_access_log_order ON recording_access_log (order_id);
