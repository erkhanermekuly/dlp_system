-- Removable media are closed by default; the security officer opens one medium on one computer for a time.
-- A request comes from the computer where the medium was refused (endpoint_id), with what is known of the medium.
ALTER TABLE approval_requests ADD COLUMN endpoint_id VARCHAR(36) NOT NULL DEFAULT '';
ALTER TABLE approval_requests ADD COLUMN details TEXT NOT NULL DEFAULT '{}';

CREATE TABLE media_grants (
	id VARCHAR(36) NOT NULL,
	serial VARCHAR(200) NOT NULL,
	endpoint_id VARCHAR(36) NOT NULL,
	granted_by VARCHAR(100) NOT NULL,
	reason TEXT NOT NULL,
	request_id VARCHAR(36) NOT NULL DEFAULT '',
	created_at VARCHAR(40) NOT NULL,
	expires_at VARCHAR(40) NOT NULL,
	revoked_at VARCHAR(40) NOT NULL DEFAULT '',
	revoked_by VARCHAR(100) NOT NULL DEFAULT '',
	PRIMARY KEY (id)
);
CREATE INDEX ix_media_grants_endpoint ON media_grants (endpoint_id, expires_at);
CREATE INDEX ix_approval_requests_endpoint ON approval_requests (endpoint_id, status);
