CREATE TABLE ransomware_episodes (
    endpoint_id TEXT NOT NULL REFERENCES endpoints (id) ON DELETE CASCADE,
    episode_id TEXT NOT NULL,
    incident_id TEXT NOT NULL UNIQUE REFERENCES incidents (id) ON DELETE CASCADE,
    PRIMARY KEY (endpoint_id, episode_id)
);
