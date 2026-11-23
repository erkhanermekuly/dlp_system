package core

import (
	"strings"
	"testing"
)

// TestAuditLegacy: the migration that made seals mandatory takes the records without a seal it finds, those of the
// first releases, as history and leaves the sealed ones out; a record without a seal that appears after it breaks
// the integrity of the log.
func TestAuditLegacy(t *testing.T) {
	t.Setenv("DLP_AUDIT_KEY", "core-test-audit-key")
	db := scratchDB(t)
	tx, err := db.Begin()
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	if err := SignedAudit(tx, "system", "test.sealed", "", nil); err != nil {
		t.Fatal(err)
	}
	unsealed := func(id string) {
		t.Helper()
		if _, err := tx.Exec("INSERT INTO audit_log (id, created_at, actor, action, target, details) VALUES (?, ?, 'admin', 'user.created', '', '{}')", id, Now()); err != nil {
			t.Fatal(err)
		}
	}
	unsealed("first-release")
	// The statement of the migration that takes the history, run on this log as the migration runs it on an old one.
	script, err := migrationFiles.ReadFile("migrations/0023_audit_legacy.sql")
	if err != nil {
		t.Fatal(err)
	}
	taken := false
	for _, statement := range splitStatements(string(script)) {
		if strings.Contains(statement, "INSERT INTO audit_legacy") {
			if _, err := tx.Exec(statement); err != nil {
				t.Fatal(err)
			}
			taken = true
		}
	}
	if !taken {
		t.Fatal("the migration does not take the unsealed records")
	}
	legacy, err := Column[string](tx, "SELECT audit_id FROM audit_legacy")
	if err != nil || len(legacy) != 1 || legacy[0] != "first-release" {
		t.Fatalf("audit_legacy = %v, %v; want only the unsealed record", legacy, err)
	}
	state, err := AuditIntegrity(tx)
	if err != nil {
		t.Fatal(err)
	}
	if state["valid"] != true || state["legacy_unsigned"] != int64(1) || state["sealed"] != int64(1) {
		t.Fatalf("with a record of the first releases: %v", state)
	}
	unsealed("put-in-later")
	if state, err = AuditIntegrity(tx); err != nil {
		t.Fatal(err)
	}
	if state["valid"] != false || state["failed_record"] != "put-in-later" {
		t.Fatalf("with an unsealed record outside the history: %v", state)
	}
}
