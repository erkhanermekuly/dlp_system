package core

// Rollout of agent releases by stages (ТЗ 2.1, AG-07; acceptance test 18). A release is offered to the device groups
// the officer chose and widens stage by stage. Every agent reports what became of the update on its computer; when
// the update fails, or the new version does not start and the agent restores the previous one, on enough computers,
// the server stops offering the release by itself until the officer starts the rollout again.

// failedUpdate tells whether a report says the update did not take: the installation failed («failed»), or the new
// version did not start and the agent restored the previous one («rolled_back»).
func failedUpdate(status string) bool { return status == "failed" || status == "rolled_back" }

// passingUpdate is a step on the way to an installation, not what became of it.
func passingUpdate(status string) bool { return status == "downloaded" || status == "verified" }

// RecordUpdateReport keeps what an agent says became of the release of that version on its computer, and pauses a
// rollout that fails: when the computers that reported a failed or rolled back update in this run of the rollout
// reach the threshold of the release, the release is switched off and the pause is audited. A version that is not a
// release (installed by hand) is not accounted.
func RecordUpdateReport(t *Tx, endpoint *Endpoint, version, status, message string) error {
	// The release is locked first, so that the reports about it are counted one after another: two computers
	// reporting at once must not both miss the threshold.
	release, err := Get[AgentRelease](t, "SELECT id, version, enabled, failure_threshold FROM agent_releases WHERE version=?"+t.ForUpdate(), version)
	if err != nil || release == nil {
		return err
	}
	known, err := Get[UpdateReport](t, "SELECT * FROM agent_update_reports WHERE release_id=? AND endpoint_id=?", release.ID, endpoint.ID)
	if err != nil {
		return err
	}
	report := UpdateReport{ReleaseID: release.ID, EndpointID: endpoint.ID, Status: status, Message: Truncate(message, 1000), ReportedAt: Now()}
	switch {
	case known == nil:
		err = Insert(t, "agent_update_reports", &report)
	case passingUpdate(status) && !passingUpdate(known.Status):
		// The agent checks for updates again and again: «verified» after a failure does not undo the failure.
	default:
		err = Update(t, "agent_update_reports", &report, "release_id", "endpoint_id")
	}
	if err != nil || !failedUpdate(status) || !release.Enabled {
		return err
	}
	failures, err := Scalar[int](t, "SELECT count(*) FROM agent_update_reports WHERE release_id=? AND status IN ('failed','rolled_back')", release.ID)
	if err != nil || failures < release.FailureThreshold {
		return err
	}
	if _, err := t.Exec("UPDATE agent_releases SET enabled=?, paused_at=? WHERE id=?", false, Now(), release.ID); err != nil {
		return err
	}
	return SignedAudit(t, "system", "release.paused", release.ID, M{"version": release.Version, "failures": failures, "threshold": release.FailureThreshold})
}
