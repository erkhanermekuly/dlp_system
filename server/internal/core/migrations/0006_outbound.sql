-- Recipients outside the platform (ТЗ 2.1: IG-02 SIEM, IG-04 web hooks, IN-07 Telegram). Each recipient reads the
-- platform's own records after its cursors, so nothing is sent from a transaction that was rolled back and nothing
-- is lost while a recipient is unreachable: delivery is at least once, from where it stopped.
CREATE TABLE outbound_targets (
	id VARCHAR(36) NOT NULL PRIMARY KEY,
	name VARCHAR(200) NOT NULL,
	kind VARCHAR(20) NOT NULL,          -- webhook | telegram | syslog
	enabled BOOLEAN NOT NULL,
	settings TEXT NOT NULL,             -- JSON, nothing secret: url, chat_id, address, protocol, format
	secret TEXT NOT NULL,               -- the signing key or the bot token, encrypted with the evidence key; '' for none
	streams TEXT NOT NULL,              -- JSON list: incidents, alarms, audit, events
	min_severity VARCHAR(20) NOT NULL,  -- incidents below it are not sent
	created_at VARCHAR(40) NOT NULL,
	created_by VARCHAR(100) NOT NULL,
	cursor_audit BIGINT NOT NULL,       -- audit_seals.sequence of the last audit record handled
	cursor_event_at VARCHAR(40) NOT NULL,
	cursor_event_id VARCHAR(36) NOT NULL,
	cursor_incident_at VARCHAR(40) NOT NULL,
	cursor_incident_id VARCHAR(36) NOT NULL,
	sent BIGINT NOT NULL,
	failed BIGINT NOT NULL,
	last_ok_at VARCHAR(40) NOT NULL,
	last_error VARCHAR(500) NOT NULL,
	last_error_at VARCHAR(40) NOT NULL
);

CREATE INDEX ix_dlp_events_received_at ON dlp_events (received_at);
CREATE INDEX ix_incidents_created_at ON incidents (created_at);
