-- Search for protected data at rest (ТЗ 2.1, DS-01 … DS-03). A task names the computers (department, group or a
-- list), the places (all local disks, folders, network shares) and when to look (once, daily, weekly at an hour of
-- the computer). The agent scans at low priority and pauses while the person works. A run is one scan of one
-- computer; its findings replace those of the previous run of the same task on that computer. A finding names the
-- file, its owner and who may read it, and what was found in it — never its content. search: computer, path and owner in
-- lower case, for the search of the report (LOWER of SQLite knows only Latin letters).
CREATE TABLE discovery_tasks (
	id VARCHAR(36) NOT NULL PRIMARY KEY,
	name VARCHAR(200) NOT NULL,
	description VARCHAR(2000) NOT NULL,
	scope TEXT NOT NULL,
	paths TEXT NOT NULL,
	schedule VARCHAR(20) NOT NULL,
	weekday INTEGER NOT NULL,
	hour INTEGER NOT NULL,
	idle_minutes INTEGER NOT NULL,
	status VARCHAR(20) NOT NULL,
	run_now_at VARCHAR(40) NOT NULL,
	created_by VARCHAR(200) NOT NULL,
	created_at VARCHAR(40) NOT NULL,
	updated_at VARCHAR(40) NOT NULL
);
CREATE INDEX ix_discovery_tasks_status ON discovery_tasks (status);

CREATE TABLE discovery_runs (
	id VARCHAR(36) NOT NULL PRIMARY KEY,
	task_id VARCHAR(36) NOT NULL REFERENCES discovery_tasks (id),
	endpoint_id VARCHAR(36) NOT NULL REFERENCES endpoints (id),
	hostname VARCHAR(255) NOT NULL,
	state VARCHAR(20) NOT NULL,
	started_at VARCHAR(40) NOT NULL,
	finished_at VARCHAR(40) NOT NULL,
	files_scanned BIGINT NOT NULL,
	files_found BIGINT NOT NULL,
	bytes_scanned BIGINT NOT NULL,
	paused_seconds BIGINT NOT NULL,
	note VARCHAR(500) NOT NULL
);
CREATE INDEX ix_discovery_runs_task ON discovery_runs (task_id, started_at);
CREATE INDEX ix_discovery_runs_endpoint ON discovery_runs (endpoint_id, started_at);

CREATE TABLE discovery_findings (
	id VARCHAR(36) NOT NULL PRIMARY KEY,
	run_id VARCHAR(36) NOT NULL REFERENCES discovery_runs (id),
	task_id VARCHAR(36) NOT NULL REFERENCES discovery_tasks (id),
	endpoint_id VARCHAR(36) NOT NULL REFERENCES endpoints (id),
	hostname VARCHAR(255) NOT NULL,
	path VARCHAR(2000) NOT NULL,
	size BIGINT NOT NULL,
	modified_at VARCHAR(40) NOT NULL,
	owner VARCHAR(300) NOT NULL,
	readers TEXT NOT NULL,
	open_to_all BOOLEAN NOT NULL,
	format VARCHAR(40) NOT NULL,
	classifications TEXT NOT NULL,
	policies TEXT NOT NULL,
	found_at VARCHAR(40) NOT NULL,
	search VARCHAR(2600) NOT NULL
);
CREATE INDEX ix_discovery_findings_task ON discovery_findings (task_id, endpoint_id);
CREATE INDEX ix_discovery_findings_run ON discovery_findings (run_id);
CREATE INDEX ix_discovery_findings_endpoint ON discovery_findings (endpoint_id, found_at);
