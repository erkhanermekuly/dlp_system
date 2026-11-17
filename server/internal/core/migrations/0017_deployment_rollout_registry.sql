-- Tokens for mass installation (ТЗ 2.1, acceptance test 2: the agent goes to 50 stations by group policy). A token
-- may register max_uses computers and counts the registrations made with it; used stays «nothing is left of it».
-- id names a token in the console without its hash; rows issued before this migration keep id '' and run out
-- within their hour.
ALTER TABLE enrollment_tokens ADD COLUMN id VARCHAR(36) NOT NULL DEFAULT '';
ALTER TABLE enrollment_tokens ADD COLUMN max_uses INTEGER NOT NULL DEFAULT 1;
ALTER TABLE enrollment_tokens ADD COLUMN uses INTEGER NOT NULL DEFAULT 0;
ALTER TABLE enrollment_tokens ADD COLUMN created_at VARCHAR(40) NOT NULL DEFAULT '';
ALTER TABLE enrollment_tokens ADD COLUMN created_by VARCHAR(100) NOT NULL DEFAULT '';
ALTER TABLE enrollment_tokens ADD COLUMN revoked_at VARCHAR(40) NOT NULL DEFAULT '';

-- Rollout of an agent release by stages (AG-07, acceptance test 18). rollout_groups: the device groups the release is
-- offered to, a JSON list, empty for every computer. paused_at: when the server stopped the rollout by itself
-- because failure_threshold computers reported a failed or rolled back update.
ALTER TABLE agent_releases ADD COLUMN rollout_groups TEXT NOT NULL DEFAULT '[]';
ALTER TABLE agent_releases ADD COLUMN failure_threshold INTEGER NOT NULL DEFAULT 3;
ALTER TABLE agent_releases ADD COLUMN paused_at VARCHAR(40) NOT NULL DEFAULT '';

-- What became of a release on a computer: the outcome its agent reported last. endpoints.update_state keeps only
-- the latest report of a computer about any version, and the next check for updates overwrites a failure there.
-- The failures are forgotten when the officer starts the rollout again, so the rows are those of its current run.
CREATE TABLE agent_update_reports (
	release_id VARCHAR(36) NOT NULL REFERENCES agent_releases (id),
	endpoint_id VARCHAR(36) NOT NULL REFERENCES endpoints (id),
	status VARCHAR(20) NOT NULL,
	message VARCHAR(1000) NOT NULL,
	reported_at VARCHAR(40) NOT NULL,
	PRIMARY KEY (release_id, endpoint_id)
);
CREATE INDEX ix_agent_update_reports_endpoint ON agent_update_reports (endpoint_id);

-- Registry status «Агент удалён или остановлен» (DR-02): the latest event the agent of a computer sent — its type,
-- its own time (urgent events are delivered out of turn, so the order of arrival does not tell the latest) and when
-- the server received it (a heartbeat after that means the agent runs again). Empty until the next event of the agent.
ALTER TABLE endpoints ADD COLUMN last_event_type VARCHAR(100) NOT NULL DEFAULT '';
ALTER TABLE endpoints ADD COLUMN last_event_at VARCHAR(40) NOT NULL DEFAULT '';
ALTER TABLE endpoints ADD COLUMN last_event_received VARCHAR(40) NOT NULL DEFAULT '';
