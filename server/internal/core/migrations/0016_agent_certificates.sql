-- Mutual TLS of the agents (ТЗ 2.1, AG-03): the fingerprint (SHA-256 of the DER) of the certificate issued to the
-- agent and when it ends. Empty: no certificate was issued yet (or the officer reset it for a new one).
ALTER TABLE endpoints ADD COLUMN cert_sha256 VARCHAR(64) NOT NULL DEFAULT '';
ALTER TABLE endpoints ADD COLUMN cert_expires_at VARCHAR(40) NOT NULL DEFAULT '';
-- Self-protection (SP-01, AG-08): until when the officer allowed this agent to be stopped and removed without the
-- uninstall password (a command from the console for one computer). Empty: not allowed.
ALTER TABLE endpoints ADD COLUMN uninstall_allowed_until VARCHAR(40) NOT NULL DEFAULT '';
