CREATE TABLE defender_detections (
    endpoint_id TEXT NOT NULL REFERENCES endpoints (id) ON DELETE CASCADE,
    detection_id TEXT NOT NULL,
    incident_id TEXT NOT NULL UNIQUE REFERENCES incidents (id) ON DELETE CASCADE,
    PRIMARY KEY (endpoint_id, detection_id)
);
