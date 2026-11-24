-- EM-01 … EM-03: the mail server of the university asks the DLP server about every letter its users send (a plugin of
-- rspamd, or any filter that can make an HTTP request). A mail gateway is that server: it has a token of its own and
-- speaks for an endpoint record of its own (registered = false: it is no agent, receives no policy and counts for no
-- licence), so its letters are events, incidents and notifications like those of a computer.
CREATE TABLE mail_gateways (
	id VARCHAR(36) NOT NULL PRIMARY KEY,
	name VARCHAR(200) NOT NULL,
	endpoint_id VARCHAR(36) NOT NULL,
	token_hash VARCHAR(64) NOT NULL UNIQUE,
	enabled BOOLEAN NOT NULL,
	-- false: the gateway only reports what it would do (every letter goes); true: it refuses and holds letters.
	enforce BOOLEAN NOT NULL,
	-- How long a held letter waits for a decision before it is refused for good, in hours.
	hold_hours INTEGER NOT NULL,
	created_at VARCHAR(40) NOT NULL,
	created_by VARCHAR(100) NOT NULL,
	last_seen VARCHAR(40) NOT NULL,
	last_version VARCHAR(100) NOT NULL,
	checked INTEGER NOT NULL,
	refused INTEGER NOT NULL,
	held INTEGER NOT NULL
);
-- A letter held until the officer decides (a policy of the channel «email» in the mode «approval», PL-04, EM-03). The
-- letter itself is kept encrypted with the key of the evidence, and only until it is decided and a while after.
CREATE TABLE mail_held (
	id VARCHAR(36) NOT NULL PRIMARY KEY,
	number VARCHAR(20) NOT NULL,
	gateway_id VARCHAR(36) NOT NULL,
	event_id VARCHAR(36) NOT NULL,
	content_key VARCHAR(64) NOT NULL,
	sender VARCHAR(320) NOT NULL,
	recipients TEXT NOT NULL,
	subject VARCHAR(300) NOT NULL,
	message_id VARCHAR(300) NOT NULL,
	size INTEGER NOT NULL,
	attachments INTEGER NOT NULL,
	policies TEXT NOT NULL,
	findings TEXT NOT NULL,
	encrypted TEXT NOT NULL,
	status VARCHAR(20) NOT NULL,
	held_at VARCHAR(40) NOT NULL,
	expires_at VARCHAR(40) NOT NULL,
	decided_by VARCHAR(100) NOT NULL,
	decided_at VARCHAR(40) NOT NULL,
	decision_reason TEXT NOT NULL,
	delivery VARCHAR(30) NOT NULL,
	delivery_error TEXT NOT NULL,
	delivery_attempts INTEGER NOT NULL,
	delivered_at VARCHAR(40) NOT NULL
);
CREATE INDEX ix_mail_held_status ON mail_held (status, held_at);
CREATE INDEX ix_mail_held_content ON mail_held (content_key);
-- The answers of the last minutes: one letter is often scanned twice (the web mail checks it before it accepts it,
-- the delivery checks it again); the second scan gets the first answer and makes no second event.
CREATE TABLE mail_checks (
	content_key VARCHAR(64) NOT NULL PRIMARY KEY,
	gateway_id VARCHAR(36) NOT NULL,
	answer TEXT NOT NULL,
	checked_at VARCHAR(40) NOT NULL
);
CREATE INDEX ix_mail_checks_at ON mail_checks (checked_at);
