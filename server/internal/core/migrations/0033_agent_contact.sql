ALTER TABLE endpoints ADD COLUMN last_agent_contact_at VARCHAR(40) NOT NULL DEFAULT '';
ALTER TABLE endpoints ADD COLUMN last_agent_rejected_at VARCHAR(40) NOT NULL DEFAULT '';
ALTER TABLE endpoints ADD COLUMN revoked_agent_contact_key VARCHAR(64) NOT NULL DEFAULT '';

CREATE INDEX ix_endpoints_revoked_agent_contact ON endpoints (revoked_agent_contact_key) WHERE revoked_agent_contact_key <> '';
