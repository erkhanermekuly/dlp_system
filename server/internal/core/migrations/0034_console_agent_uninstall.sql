ALTER TABLE endpoints ADD COLUMN uninstall_claimed_at VARCHAR(40) NOT NULL DEFAULT '';
UPDATE endpoints SET uninstall_allowed_until = '' WHERE uninstall_allowed_until <> '';
DELETE FROM settings WHERE "key" = 'agent_uninstall_password';
