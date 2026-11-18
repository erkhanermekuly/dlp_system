-- IG-03: tokens of external systems for the REST API, each with its own rights.
CREATE TABLE api_tokens (
	id VARCHAR(36) NOT NULL PRIMARY KEY,
	name VARCHAR(200) NOT NULL,
	token_hash VARCHAR(64) NOT NULL UNIQUE,
	permissions JSON NOT NULL,
	created_by VARCHAR(200) NOT NULL,
	created_at VARCHAR(40) NOT NULL,
	expires_at VARCHAR(40) NOT NULL,
	last_used_at VARCHAR(40) NOT NULL,
	enabled BOOLEAN NOT NULL
);
