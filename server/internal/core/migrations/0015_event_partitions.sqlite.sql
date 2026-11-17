-- The local database has no partitions (ТЗ 2.1, DT-01 is about the network installation on PostgreSQL); it only
-- marks the events linked to an incident as the network installation does, so the code is the same for both.
ALTER TABLE dlp_events ADD COLUMN held BOOLEAN NOT NULL DEFAULT 0;
UPDATE dlp_events SET held = 1 WHERE id IN (SELECT event_id FROM incident_events);
CREATE INDEX IF NOT EXISTS ix_dlp_events_received_at ON dlp_events (received_at);
