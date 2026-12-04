ALTER TABLE watch_orders ADD COLUMN hourly_snapshots BOOLEAN NOT NULL DEFAULT FALSE;

CREATE TABLE watch_capture_reports (
	endpoint_id VARCHAR(36) NOT NULL REFERENCES endpoints (id) ON DELETE CASCADE,
	order_id VARCHAR(36) NOT NULL REFERENCES watch_orders (id) ON DELETE CASCADE,
	status VARCHAR(20) NOT NULL,
	reported_at VARCHAR(40) NOT NULL,
	PRIMARY KEY (endpoint_id, order_id)
);

CREATE INDEX ix_watch_capture_reports_order ON watch_capture_reports (order_id);
CREATE INDEX ix_recording_frames_order_sequence ON recording_frames (order_id, captured_at, monitor, id);
DROP INDEX IF EXISTS ix_recording_frames_order_time;
