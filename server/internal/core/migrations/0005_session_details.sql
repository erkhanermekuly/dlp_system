-- What a login to a Linux server ran and why it may have no recording:
--   command      what the SSH client asked to run ('' for an interactive login);
--   no_terminal  the login had no terminal (ssh -T, ssh host command, file transfers); its output is recorded as text;
--   detail       for unrecorded 'own_command' the ForceCommand sshd gives the account, for 'no_shell' its shell.
ALTER TABLE admin_sessions ADD COLUMN command VARCHAR(1000) NOT NULL DEFAULT '';
ALTER TABLE admin_sessions ADD COLUMN no_terminal BOOLEAN NOT NULL DEFAULT FALSE;
ALTER TABLE admin_sessions ADD COLUMN detail VARCHAR(200) NOT NULL DEFAULT '';
