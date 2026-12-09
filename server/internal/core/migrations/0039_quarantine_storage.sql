CREATE TABLE endpoint_quarantine_storage (
    endpoint_id TEXT NOT NULL PRIMARY KEY REFERENCES endpoints (id) ON DELETE CASCADE,
    used_bytes BIGINT NOT NULL CHECK (used_bytes >= 0),
    quota_bytes BIGINT NOT NULL CHECK (quota_bytes >= 0),
    disk_free_bytes BIGINT NOT NULL CHECK (disk_free_bytes >= 0),
    disk_reserve_bytes BIGINT NOT NULL CHECK (disk_reserve_bytes >= 0),
    reported_at TEXT NOT NULL
);
