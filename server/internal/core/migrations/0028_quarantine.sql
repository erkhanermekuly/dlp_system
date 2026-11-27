-- The files the agents took off removable media into quarantine (US-05), a line per file, written from the event that
-- reported it: where the file was, which rules took it, whose it was. The file itself stays on the computer of the
-- person. The security officer may decide to give it back (state «release_requested», with the reason); the agent
-- carries the decision out and reports what came of it («released», or «failed» with the reason — the file then stays
-- kept and may be asked for again). «purged»: the agent removed the file when its retention ran out.
CREATE TABLE quarantine_items (
	id VARCHAR(64) NOT NULL PRIMARY KEY,
	endpoint_id VARCHAR(36) NOT NULL REFERENCES endpoints (id),
	event_id VARCHAR(64) NOT NULL,
	path TEXT NOT NULL,
	size BIGINT NOT NULL,
	sha256 VARCHAR(64) NOT NULL,
	policies TEXT NOT NULL,
	username VARCHAR(200) NOT NULL,
	serial VARCHAR(200) NOT NULL,
	quarantined_at VARCHAR(40) NOT NULL,
	state VARCHAR(20) NOT NULL,
	request_id VARCHAR(36) NOT NULL,
	requested_by VARCHAR(100) NOT NULL,
	requested_at VARCHAR(40) NOT NULL,
	reason TEXT NOT NULL,
	resolved_at VARCHAR(40) NOT NULL,
	result VARCHAR(100) NOT NULL
);
CREATE INDEX ix_quarantine_items_endpoint ON quarantine_items (endpoint_id, state);
CREATE INDEX ix_quarantine_items_quarantined ON quarantine_items (quarantined_at);
