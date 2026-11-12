-- The university directory, Active Directory or LDAP (ТЗ 2.1: AC-01, IG-01, DR-04, PV-01).
--   users.source            'local' (password kept here) or 'directory' (password checked by the directory at sign-in)
--   users.external_dn       the distinguished name of a directory account
--   privileged_accounts.source  '' for an account entered by hand, else the directory group it comes from
ALTER TABLE users ADD COLUMN source VARCHAR(20) NOT NULL DEFAULT 'local';
ALTER TABLE users ADD COLUMN external_dn VARCHAR(500) NOT NULL DEFAULT '';
ALTER TABLE privileged_accounts ADD COLUMN source VARCHAR(500) NOT NULL DEFAULT '';
