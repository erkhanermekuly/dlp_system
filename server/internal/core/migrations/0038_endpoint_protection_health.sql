CREATE TABLE endpoint_protection_health (
    endpoint_id TEXT NOT NULL REFERENCES endpoints (id) ON DELETE CASCADE,
    kind TEXT NOT NULL,
    last_confirmed_at TEXT NOT NULL,
    missing_since TEXT,
    absence_samples INTEGER NOT NULL DEFAULT 0 CHECK (absence_samples BETWEEN 0 AND 2),
    PRIMARY KEY (endpoint_id, kind),
    CHECK ((absence_samples = 0 AND missing_since IS NULL) OR (absence_samples > 0 AND missing_since IS NOT NULL))
);

CREATE INDEX endpoint_protection_missing ON endpoint_protection_health (absence_samples) WHERE missing_since IS NOT NULL;
