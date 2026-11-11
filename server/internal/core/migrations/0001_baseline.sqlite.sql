CREATE TABLE agent_releases (
	id VARCHAR(36) NOT NULL, 
	version VARCHAR(50) NOT NULL, 
	sha256 VARCHAR(64) NOT NULL, 
	manifest JSON NOT NULL, 
	signature TEXT NOT NULL, 
	package BLOB NOT NULL, 
	enabled BOOLEAN NOT NULL, 
	PRIMARY KEY (id), 
	UNIQUE (version)
);

CREATE TABLE agent_versions (
	version VARCHAR(50) NOT NULL, 
	status VARCHAR(20) NOT NULL, 
	first_seen VARCHAR(40) NOT NULL, 
	notes TEXT NOT NULL, 
	PRIMARY KEY (version)
);

CREATE TABLE approval_requests (
	id VARCHAR(36) NOT NULL, 
	serial VARCHAR(200) NOT NULL, 
	department VARCHAR(200) NOT NULL, 
	reason TEXT NOT NULL, 
	requester VARCHAR(100) NOT NULL, 
	status VARCHAR(30) NOT NULL, 
	created_at VARCHAR(40) NOT NULL, 
	expires_at VARCHAR(40) NOT NULL, 
	decision JSON NOT NULL, 
	PRIMARY KEY (id)
);

CREATE TABLE audit_log (
	id VARCHAR(36) NOT NULL, 
	created_at VARCHAR(40) NOT NULL, 
	actor VARCHAR(200) NOT NULL, 
	action VARCHAR(100) NOT NULL, 
	target VARCHAR(200) NOT NULL, 
	details JSON NOT NULL, 
	PRIMARY KEY (id)
);

CREATE INDEX ix_audit_log_created_at ON audit_log (created_at);

CREATE TABLE audit_seals (
	sequence INTEGER NOT NULL, 
	audit_id VARCHAR(36) NOT NULL, 
	previous VARCHAR(64) NOT NULL, 
	signature VARCHAR(64) NOT NULL, 
	PRIMARY KEY (sequence), 
	UNIQUE (audit_id)
);

CREATE TABLE backup_runs (
	id VARCHAR(36) NOT NULL, 
	kind VARCHAR(20) NOT NULL, 
	status VARCHAR(20) NOT NULL, 
	occurred_at VARCHAR(40) NOT NULL, 
	received_at VARCHAR(40) NOT NULL, 
	archive_name VARCHAR(200) NOT NULL, 
	sha256 VARCHAR(64) NOT NULL, 
	size BIGINT NOT NULL, 
	verification VARCHAR(1000) NOT NULL, 
	PRIMARY KEY (id)
);

CREATE INDEX ix_backup_runs_occurred_at ON backup_runs (occurred_at);

CREATE TABLE departments (
	id VARCHAR(36) NOT NULL, 
	name VARCHAR(200) NOT NULL, 
	created_at VARCHAR(40) NOT NULL, 
	PRIMARY KEY (id), 
	UNIQUE (name)
);

CREATE TABLE endpoint_groups (
	id VARCHAR(36) NOT NULL, 
	name VARCHAR(200) NOT NULL, 
	description TEXT NOT NULL, 
	created_at VARCHAR(40) NOT NULL, 
	PRIMARY KEY (id), 
	UNIQUE (name)
);

CREATE TABLE endpoints (
	id VARCHAR(36) NOT NULL, 
	hostname VARCHAR(200) NOT NULL, 
	username VARCHAR(200) NOT NULL, 
	ip VARCHAR(100) NOT NULL, 
	os VARCHAR(200) NOT NULL, 
	agent_version VARCHAR(50) NOT NULL, 
	department VARCHAR(200) NOT NULL, 
	"group" VARCHAR(200) NOT NULL, 
	enrolled_at VARCHAR(40) NOT NULL, 
	last_seen VARCHAR(40) NOT NULL, 
	enabled BOOLEAN NOT NULL, 
	token_hash VARCHAR(64) NOT NULL, 
	policy_state JSON NOT NULL, 
	capabilities JSON NOT NULL, 
	registered BOOLEAN NOT NULL, 
	update_state JSON, 
	PRIMARY KEY (id), 
	UNIQUE (token_hash)
);

CREATE INDEX ix_endpoints_department ON endpoints (department);

CREATE INDEX ix_endpoints_hostname ON endpoints (hostname);

CREATE TABLE enrollment_tokens (
	token_hash VARCHAR(64) NOT NULL, 
	department VARCHAR(200) NOT NULL, 
	"group" VARCHAR(200) NOT NULL, 
	expires INTEGER NOT NULL, 
	used BOOLEAN NOT NULL, 
	PRIMARY KEY (token_hash)
);

CREATE TABLE integrations (
	id VARCHAR(36) NOT NULL, 
	name VARCHAR(200) NOT NULL, 
	channel VARCHAR(20) NOT NULL, 
	token_hash VARCHAR(64) NOT NULL, 
	endpoint_ids JSON NOT NULL, 
	enabled BOOLEAN NOT NULL, 
	created_at VARCHAR(40) NOT NULL, 
	PRIMARY KEY (id), 
	UNIQUE (token_hash)
);

CREATE TABLE permissions (
	id VARCHAR(30) NOT NULL, 
	name VARCHAR(200) NOT NULL, 
	PRIMARY KEY (id)
);

CREATE TABLE policies (
	id VARCHAR(36) NOT NULL, 
	name VARCHAR(200) NOT NULL, 
	status VARCHAR(30) NOT NULL, 
	version INTEGER NOT NULL, 
	config JSON NOT NULL, 
	updated_at VARCHAR(40) NOT NULL, 
	PRIMARY KEY (id)
);

CREATE TABLE roles (
	id VARCHAR(30) NOT NULL, 
	name VARCHAR(100) NOT NULL, 
	PRIMARY KEY (id)
);

CREATE TABLE settings (
	"key" VARCHAR(100) NOT NULL, 
	value JSON NOT NULL, 
	PRIMARY KEY ("key")
);

CREATE TABLE trusted_devices (
	id VARCHAR(36) NOT NULL, 
	serial VARCHAR(200) NOT NULL, 
	name VARCHAR(200) NOT NULL, 
	department VARCHAR(200) NOT NULL, 
	expires_at VARCHAR(40) NOT NULL, 
	approved_by VARCHAR(100) NOT NULL, 
	reason TEXT NOT NULL, 
	enabled BOOLEAN NOT NULL, 
	"group" VARCHAR(200) NOT NULL, 
	PRIMARY KEY (id), 
	UNIQUE (serial)
);

CREATE TABLE users (
	id VARCHAR(36) NOT NULL, 
	username VARCHAR(100) NOT NULL, 
	name VARCHAR(200) NOT NULL, 
	password TEXT NOT NULL, 
	role VARCHAR(30) NOT NULL, 
	department VARCHAR(200) NOT NULL, 
	enabled BOOLEAN NOT NULL, 
	failures INTEGER NOT NULL, 
	locked_until INTEGER NOT NULL, 
	mfa_secret TEXT NOT NULL, 
	mfa_enabled BOOLEAN NOT NULL, 
	last_totp INTEGER NOT NULL, 
	PRIMARY KEY (id), 
	UNIQUE (username)
);

CREATE TABLE device_inventory (
	id VARCHAR(36) NOT NULL, 
	endpoint_id VARCHAR(36) NOT NULL, 
	identity VARCHAR(300) NOT NULL, 
	serial VARCHAR(200) NOT NULL, 
	model VARCHAR(200) NOT NULL, 
	vendor VARCHAR(200) NOT NULL, 
	pnp_device_id VARCHAR(300) NOT NULL, 
	device_type VARCHAR(60) NOT NULL, 
	first_seen VARCHAR(40) NOT NULL, 
	last_seen VARCHAR(40) NOT NULL, 
	connections INTEGER NOT NULL, 
	trusted BOOLEAN NOT NULL, 
	PRIMARY KEY (id), 
	UNIQUE (endpoint_id, identity), 
	FOREIGN KEY(endpoint_id) REFERENCES endpoints (id)
);

CREATE INDEX ix_device_inventory_endpoint_id ON device_inventory (endpoint_id);

CREATE INDEX ix_device_inventory_serial ON device_inventory (serial);

CREATE TABLE dlp_events (
	id VARCHAR(36) NOT NULL, 
	endpoint_id VARCHAR(36) NOT NULL, 
	event_type VARCHAR(100) NOT NULL, 
	occurred_at VARCHAR(40) NOT NULL, 
	received_at VARCHAR(40) NOT NULL, 
	username VARCHAR(200) NOT NULL, 
	severity VARCHAR(20) NOT NULL, 
	outcome VARCHAR(40) NOT NULL, 
	details JSON NOT NULL, 
	matches JSON NOT NULL, 
	PRIMARY KEY (id), 
	FOREIGN KEY(endpoint_id) REFERENCES endpoints (id)
);

CREATE INDEX ix_dlp_events_endpoint_id ON dlp_events (endpoint_id);

CREATE INDEX ix_dlp_events_event_type ON dlp_events (event_type);

CREATE INDEX ix_dlp_events_occurred_at ON dlp_events (occurred_at);

CREATE TABLE endpoint_group_members (
	group_id VARCHAR(36) NOT NULL, 
	endpoint_id VARCHAR(36) NOT NULL, 
	PRIMARY KEY (group_id, endpoint_id), 
	FOREIGN KEY(group_id) REFERENCES endpoint_groups (id), 
	FOREIGN KEY(endpoint_id) REFERENCES endpoints (id)
);

CREATE INDEX ix_endpoint_group_members_endpoint_id ON endpoint_group_members (endpoint_id);

CREATE TABLE enrollment_receipts (
	token_hash VARCHAR(64) NOT NULL, 
	endpoint_id VARCHAR(36) NOT NULL, 
	expires INTEGER NOT NULL, 
	PRIMARY KEY (token_hash), 
	FOREIGN KEY(endpoint_id) REFERENCES endpoints (id)
);

CREATE TABLE incidents (
	id VARCHAR(36) NOT NULL, 
	number VARCHAR(40) NOT NULL, 
	title VARCHAR(200) NOT NULL, 
	endpoint_id VARCHAR(36) NOT NULL, 
	policy_id VARCHAR(36) NOT NULL, 
	severity VARCHAR(20) NOT NULL, 
	status VARCHAR(30) NOT NULL, 
	assignee VARCHAR(200) NOT NULL, 
	created_at VARCHAR(40) NOT NULL, 
	updated_at VARCHAR(40) NOT NULL, 
	resolution TEXT NOT NULL, 
	event_ids JSON NOT NULL, 
	history JSON NOT NULL, 
	PRIMARY KEY (id), 
	UNIQUE (number), 
	FOREIGN KEY(endpoint_id) REFERENCES endpoints (id), 
	FOREIGN KEY(policy_id) REFERENCES policies (id)
);

CREATE INDEX ix_incidents_endpoint_id ON incidents (endpoint_id);

CREATE INDEX ix_incidents_severity ON incidents (severity);

CREATE INDEX ix_incidents_status ON incidents (status);

CREATE TABLE policy_assignments (
	id VARCHAR(36) NOT NULL, 
	policy_id VARCHAR(36) NOT NULL, 
	version INTEGER NOT NULL, 
	target_type VARCHAR(20) NOT NULL, 
	target VARCHAR(200) NOT NULL, 
	created_at VARCHAR(40) NOT NULL, 
	PRIMARY KEY (id), 
	FOREIGN KEY(policy_id) REFERENCES policies (id)
);

CREATE INDEX ix_policy_assignments_policy_id ON policy_assignments (policy_id);

CREATE TABLE policy_publications (
	policy_id VARCHAR(36) NOT NULL, 
	version INTEGER NOT NULL, 
	config JSON NOT NULL, 
	enabled BOOLEAN NOT NULL, 
	published_at VARCHAR(40) NOT NULL, 
	author VARCHAR(100) NOT NULL, 
	PRIMARY KEY (policy_id), 
	FOREIGN KEY(policy_id) REFERENCES policies (id)
);

CREATE TABLE policy_reviews (
	id VARCHAR(36) NOT NULL, 
	policy_id VARCHAR(36) NOT NULL, 
	version INTEGER NOT NULL, 
	reviewer VARCHAR(100) NOT NULL, 
	comment TEXT NOT NULL, 
	reviewed_at VARCHAR(40) NOT NULL, 
	PRIMARY KEY (id), 
	FOREIGN KEY(policy_id) REFERENCES policies (id)
);

CREATE INDEX ix_policy_reviews_policy_id ON policy_reviews (policy_id);

CREATE TABLE policy_versions (
	id VARCHAR(36) NOT NULL, 
	policy_id VARCHAR(36) NOT NULL, 
	version INTEGER NOT NULL, 
	config JSON NOT NULL, 
	author VARCHAR(100) NOT NULL, 
	created_at VARCHAR(40) NOT NULL, 
	PRIMARY KEY (id), 
	UNIQUE (policy_id, version), 
	FOREIGN KEY(policy_id) REFERENCES policies (id)
);

CREATE TABLE role_permissions (
	role_id VARCHAR(30) NOT NULL, 
	permission_id VARCHAR(30) NOT NULL, 
	PRIMARY KEY (role_id, permission_id), 
	FOREIGN KEY(role_id) REFERENCES roles (id), 
	FOREIGN KEY(permission_id) REFERENCES permissions (id)
);

CREATE TABLE sessions (
	token_hash VARCHAR(64) NOT NULL, 
	user_id VARCHAR(36) NOT NULL, 
	created INTEGER NOT NULL, 
	last_seen INTEGER NOT NULL, 
	PRIMARY KEY (token_hash), 
	FOREIGN KEY(user_id) REFERENCES users (id)
);

CREATE TABLE user_access_state (
	user_id VARCHAR(36) NOT NULL, 
	revision INTEGER NOT NULL, 
	PRIMARY KEY (user_id), 
	FOREIGN KEY(user_id) REFERENCES users (id)
);

CREATE TABLE user_roles (
	user_id VARCHAR(36) NOT NULL, 
	role_id VARCHAR(30) NOT NULL, 
	PRIMARY KEY (user_id, role_id), 
	FOREIGN KEY(user_id) REFERENCES users (id), 
	FOREIGN KEY(role_id) REFERENCES roles (id)
);

CREATE TABLE user_security (
	user_id VARCHAR(36) NOT NULL, 
	recovery_hashes JSON NOT NULL, 
	must_change_password BOOLEAN NOT NULL, 
	PRIMARY KEY (user_id), 
	FOREIGN KEY(user_id) REFERENCES users (id)
);

CREATE TABLE evidence (
	id VARCHAR(36) NOT NULL, 
	incident_id VARCHAR(36) NOT NULL, 
	filename VARCHAR(200) NOT NULL, 
	sha256 VARCHAR(64) NOT NULL, 
	size INTEGER NOT NULL, 
	encrypted BLOB NOT NULL, 
	created_at VARCHAR(40) NOT NULL, 
	author VARCHAR(100) NOT NULL, 
	legal_hold BOOLEAN NOT NULL, 
	PRIMARY KEY (id), 
	FOREIGN KEY(incident_id) REFERENCES incidents (id)
);

CREATE INDEX ix_evidence_incident_id ON evidence (incident_id);

CREATE TABLE incident_actions (
	id VARCHAR(36) NOT NULL, 
	incident_id VARCHAR(36) NOT NULL, 
	at VARCHAR(40) NOT NULL, 
	actor VARCHAR(200) NOT NULL, 
	status VARCHAR(30) NOT NULL, 
	comment TEXT NOT NULL, 
	resolution TEXT NOT NULL, 
	assignee VARCHAR(200) NOT NULL, 
	PRIMARY KEY (id), 
	FOREIGN KEY(incident_id) REFERENCES incidents (id)
);

CREATE INDEX ix_incident_actions_incident_id ON incident_actions (incident_id);

CREATE TABLE incident_events (
	incident_id VARCHAR(36) NOT NULL, 
	event_id VARCHAR(36) NOT NULL, 
	PRIMARY KEY (incident_id, event_id), 
	FOREIGN KEY(incident_id) REFERENCES incidents (id), 
	FOREIGN KEY(event_id) REFERENCES dlp_events (id)
);

CREATE INDEX ix_incident_events_event_id ON incident_events (event_id);

CREATE TABLE notifications (
	id VARCHAR(36) NOT NULL, 
	incident_id VARCHAR(36) NOT NULL, 
	title VARCHAR(200) NOT NULL, 
	severity VARCHAR(20) NOT NULL, 
	created_at VARCHAR(40) NOT NULL, 
	PRIMARY KEY (id), 
	FOREIGN KEY(incident_id) REFERENCES incidents (id)
);

CREATE INDEX ix_notifications_incident_id ON notifications (incident_id);

CREATE TABLE operational_alerts (
	id VARCHAR(36) NOT NULL, 
	"key" VARCHAR(200) NOT NULL, 
	kind VARCHAR(60) NOT NULL, 
	severity VARCHAR(20) NOT NULL, 
	title VARCHAR(250) NOT NULL, 
	endpoint_id VARCHAR(36), 
	incident_id VARCHAR(36), 
	status VARCHAR(30) NOT NULL, 
	first_seen VARCHAR(40) NOT NULL, 
	last_seen VARCHAR(40) NOT NULL, 
	resolved_at VARCHAR(40), 
	episodes INTEGER NOT NULL, 
	details JSON NOT NULL, 
	history JSON NOT NULL, 
	PRIMARY KEY (id), 
	UNIQUE ("key"), 
	FOREIGN KEY(endpoint_id) REFERENCES endpoints (id), 
	FOREIGN KEY(incident_id) REFERENCES incidents (id)
);

CREATE INDEX ix_operational_alerts_kind ON operational_alerts (kind);

CREATE INDEX ix_operational_alerts_status ON operational_alerts (status);

CREATE TABLE enforcement_tests (
	id VARCHAR(36) NOT NULL, 
	endpoint_id VARCHAR(36) NOT NULL, 
	mechanism VARCHAR(100) NOT NULL, 
	os VARCHAR(200) NOT NULL, 
	agent_version VARCHAR(50) NOT NULL, 
	tested_at VARCHAR(40) NOT NULL, 
	expires_at VARCHAR(40) NOT NULL, 
	tester VARCHAR(100) NOT NULL, 
	evidence_id VARCHAR(36) NOT NULL, 
	notes TEXT NOT NULL, 
	PRIMARY KEY (id), 
	FOREIGN KEY(endpoint_id) REFERENCES endpoints (id), 
	FOREIGN KEY(evidence_id) REFERENCES evidence (id)
);

CREATE INDEX ix_enforcement_tests_endpoint_id ON enforcement_tests (endpoint_id);

CREATE TABLE notification_reads (
	user_id VARCHAR(36) NOT NULL, 
	notification_id VARCHAR(36) NOT NULL, 
	PRIMARY KEY (user_id, notification_id), 
	FOREIGN KEY(user_id) REFERENCES users (id), 
	FOREIGN KEY(notification_id) REFERENCES notifications (id)
);
