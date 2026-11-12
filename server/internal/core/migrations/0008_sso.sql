-- Single sign-on (ТЗ 2.1, AC-01): the ID token of an SSO session, so that leaving the console also ends the session
-- at the identity provider without asking the person again.
ALTER TABLE sessions ADD COLUMN id_token TEXT NOT NULL DEFAULT '';
