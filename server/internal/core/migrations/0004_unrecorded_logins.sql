-- A login to a protected Linux server that PAM reported but the session recorder never saw (the user's shell
-- started something else before it, or the account has its own ForceCommand): '' for an ordinary session,
-- 'no_recorder' for such a login. Its terminal output is not recorded.
ALTER TABLE admin_sessions ADD COLUMN unrecorded VARCHAR(30) NOT NULL DEFAULT '';
