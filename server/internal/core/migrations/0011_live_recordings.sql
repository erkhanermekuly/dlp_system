-- Recorded live viewings (Контроль → «Записать видео»). While an officer watches the screen of a computer, the
-- officer may record what is shown: the viewing goes on and every picture that comes is also kept. A picture is
-- stored like the recordings of special control — a file sealed with AES-256-GCM in the recordings folder
-- (live/<recording>/<seq>.bin) — and described by a row of live_recording_frames; a state without a picture
-- (screen locked, excluded window, nobody signed in) is a row without a file. A picture equal to the one kept
-- just before is not stored again: the player shows the previous one until the next row. A recording is kept
-- 180 days from its start (expires_at), then deleted with its files.
CREATE TABLE live_recordings (
	id VARCHAR(36) NOT NULL PRIMARY KEY,
	endpoint_id VARCHAR(36) NOT NULL REFERENCES endpoints (id),
	hostname VARCHAR(255) NOT NULL,
	username VARCHAR(200) NOT NULL,
	view_id VARCHAR(36) NOT NULL,
	reason VARCHAR(1000) NOT NULL,
	started_by VARCHAR(200) NOT NULL,
	started_at VARCHAR(40) NOT NULL,
	ended_at VARCHAR(40) NOT NULL,
	ended_how VARCHAR(30) NOT NULL,
	last_frame_at VARCHAR(40) NOT NULL,
	frames INTEGER NOT NULL,
	bytes BIGINT NOT NULL,
	expires_at VARCHAR(40) NOT NULL
);
CREATE INDEX ix_live_recordings_started ON live_recordings (started_at);
CREATE INDEX ix_live_recordings_endpoint ON live_recordings (endpoint_id, started_at);
CREATE INDEX ix_live_recordings_expires ON live_recordings (expires_at);

-- at_ms: when the picture came, in milliseconds from the start of the recording by the server's clock (the
-- timeline of the player, consistent with started_at and ended_at); captured_at: when the agent took it, by the
-- computer's clock.
CREATE TABLE live_recording_frames (
	recording_id VARCHAR(36) NOT NULL REFERENCES live_recordings (id),
	seq INTEGER NOT NULL,
	at_ms BIGINT NOT NULL,
	captured_at VARCHAR(40) NOT NULL,
	state VARCHAR(20) NOT NULL,
	process VARCHAR(200) NOT NULL,
	window_title VARCHAR(300) NOT NULL,
	width INTEGER NOT NULL,
	height INTEGER NOT NULL,
	monitor INTEGER NOT NULL,
	monitors INTEGER NOT NULL,
	size INTEGER NOT NULL,
	sha256 VARCHAR(64) NOT NULL,
	storage_key VARCHAR(200) NOT NULL,
	PRIMARY KEY (recording_id, seq)
);

-- Openings of recordings. Opening a recording is written to the audit log and gives an id; the pictures of the
-- recording are given only with an id of an opening by the same officer, for two hours. So nobody sees a recorded
-- screen without the audit log saying who opened which recording and when.
CREATE TABLE live_recording_access (
	id VARCHAR(36) NOT NULL PRIMARY KEY,
	recording_id VARCHAR(36) NOT NULL REFERENCES live_recordings (id),
	viewer VARCHAR(200) NOT NULL,
	opened_at VARCHAR(40) NOT NULL
);
CREATE INDEX ix_live_recording_access_recording ON live_recording_access (recording_id);
