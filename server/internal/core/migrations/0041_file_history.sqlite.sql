-- Index just the events that carry a full digest.
CREATE INDEX IF NOT EXISTS ix_dlp_events_sha256 ON dlp_events (lower(details ->> 'sha256'), occurred_at, id)
    WHERE length(details ->> 'sha256')=64;
