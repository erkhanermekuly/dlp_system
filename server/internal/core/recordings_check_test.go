package core

import (
	"context"
	"os"
	"path/filepath"
	"testing"
)

func TestCheckRestoredRecordings(t *testing.T) {
	work := t.TempDir()
	directory := filepath.Join(work, "recordings")
	t.Setenv("DLP_RECORDINGS_DIR", directory)
	t.Setenv("DLP_RECORDING_KEY", "a synthetic recording key")
	t.Setenv("DLP_RECORDING_KEY_FILE", filepath.Join(work, "missing.key"))
	address := "sqlite:///" + filepath.ToSlash(filepath.Join(work, "restored.db"))
	db, err := Open(address)
	if err != nil {
		t.Fatal(err)
	}
	defer db.SQL.Close()
	const data = "synthetic recording"
	for _, table := range []string{"recording_frames", "watch_shadow_copies", "live_recording_frames", "admin_session_frames", "admin_session_terminal"} {
		if _, err := db.SQL.Exec("CREATE TABLE " + table + " (storage_key TEXT, size BIGINT, stored BIGINT, sha256 TEXT, state TEXT)"); err != nil {
			t.Fatal(err)
		}
		key := table + "/one.bin"
		if err := PutRecording(key, []byte(data)); err != nil {
			t.Fatal(err)
		}
		size := len(data)
		if table == "watch_shadow_copies" {
			size += 100 // the retained copy is smaller than the original file
		}
		if _, err := db.SQL.Exec("INSERT INTO "+table+" VALUES (?, ?, ?, ?, 'streaming')", key, size, len(data), Digest(data)); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := db.SQL.Exec("INSERT INTO live_recording_frames VALUES ('', 0, 0, '', 'locked'), ('', 0, 0, ?, 'no_session')", Digest("")); err != nil {
		t.Fatal(err)
	}
	report, err := CheckRestoredRecordings(context.Background(), address, directory)
	if err != nil || !report.Valid || len(report.Kinds) != len(recordingsCheckQueries) {
		t.Fatalf("restored recordings: %+v, %v", report, err)
	}
	for kind, counts := range report.Kinds {
		if counts.Verified != 1 || kind == "live_frames" && counts.NoFile != 2 {
			t.Fatalf("%s: %+v", kind, counts)
		}
	}

	missing := filepath.Join(directory, "recording_frames", "one.bin")
	if err := os.Remove(missing); err != nil {
		t.Fatal(err)
	}
	corrupt := filepath.Join(directory, "admin_session_terminal", "one.bin")
	sealed, err := os.ReadFile(corrupt)
	if err != nil {
		t.Fatal(err)
	}
	sealed[len(sealed)-1] ^= 1
	if err := os.WriteFile(corrupt, sealed, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := db.SQL.Exec("UPDATE admin_session_frames SET sha256=?", Digest("different content")); err != nil {
		t.Fatal(err)
	}
	if _, err := db.SQL.Exec("UPDATE watch_shadow_copies SET stored=stored+1"); err != nil {
		t.Fatal(err)
	}
	if _, err := db.SQL.Exec("INSERT INTO live_recording_frames VALUES ('', 0, 0, '', 'streaming')"); err != nil {
		t.Fatal(err)
	}
	report, err = CheckRestoredRecordings(context.Background(), address, directory)
	if err != nil || report.Valid || report.Kinds["watch_frames"].Missing != 1 || report.Kinds["server_terminal"].Invalid != 1 ||
		report.Kinds["server_frames"].Invalid != 1 || report.Kinds["shadow_copies"].Invalid != 1 || report.Kinds["live_frames"].Invalid != 1 {
		t.Fatalf("incomplete or damaged recording set passed: %+v, %v", report, err)
	}

	t.Setenv("DLP_RECORDING_KEY", "")
	if _, err := CheckRestoredRecordings(context.Background(), address, directory); err == nil {
		t.Fatal("missing recording key was accepted")
	}
	if _, err := os.Stat(os.Getenv("DLP_RECORDING_KEY_FILE")); !os.IsNotExist(err) {
		t.Fatal("the read-only check created the missing key")
	}
}

func TestCheckRestoredRecordingsEmptyAndMissingDatabase(t *testing.T) {
	db := scratchDB(t)
	directory := t.TempDir()
	address := "sqlite:///" + filepath.ToSlash(db.Path)
	report, err := CheckRestoredRecordings(context.Background(), address, directory)
	if err != nil || !report.Valid || len(report.Kinds) != len(recordingsCheckQueries) {
		t.Fatalf("empty recording set: %+v, %v", report, err)
	}
	missing := filepath.Join(directory, "missing.db")
	if _, err := CheckRestoredRecordings(context.Background(), "sqlite:///"+filepath.ToSlash(missing), directory); err == nil {
		t.Fatal("missing database was accepted")
	}
	if _, err := os.Stat(missing); !os.IsNotExist(err) {
		t.Fatal("the read-only check created the missing database")
	}
}
