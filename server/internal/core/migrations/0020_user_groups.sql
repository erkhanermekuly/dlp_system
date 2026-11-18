-- PL-02: the groups of the directory the person at the computer belongs to, as the agent read them from the
-- token of the session («DOMAIN\group»); the rules limited to groups apply only while such a person works there.
ALTER TABLE endpoints ADD COLUMN user_groups TEXT NOT NULL DEFAULT '[]';
