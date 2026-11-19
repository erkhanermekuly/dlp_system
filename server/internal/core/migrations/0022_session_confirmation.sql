-- OWASP ASVS 3.7.1 (ТЗ 2.1, SC-05): the moment the password was last entered in this session (sign-in or confirmation);
-- the most sensitive actions need it within the last minutes.
ALTER TABLE sessions ADD COLUMN confirmed BIGINT NOT NULL DEFAULT 0;
