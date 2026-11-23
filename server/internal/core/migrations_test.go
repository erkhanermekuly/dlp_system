package core

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestCopyFile: the copy of the database before a migration is made in pieces and is exact; a longer file of the same
// name is replaced whole; a copy that could not be made leaves nothing that looks like a copy.
func TestCopyFile(t *testing.T) {
	folder := t.TempDir()
	source := filepath.Join(folder, "local.db")
	content := make([]byte, 3<<20+12345) // several times the buffer io.Copy uses
	for i := range content {
		content[i] = byte(i*31 + i/7)
	}
	if err := os.WriteFile(source, content, 0o600); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(folder, "backups", "local-schema-0022.db")
	if err := os.MkdirAll(filepath.Dir(target), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(target, bytes.Repeat([]byte("old"), 2<<20), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := copyFile(source, target); err != nil {
		t.Fatal(err)
	}
	copied, err := os.ReadFile(target)
	if err != nil || !bytes.Equal(copied, content) {
		t.Fatalf("the copy differs from the database (%d bytes, %v)", len(copied), err)
	}
	if err := copyFile(filepath.Join(folder, "missing.db"), filepath.Join(folder, "backups", "none.db")); err == nil {
		t.Fatal("a missing database was copied")
	}
	if _, err := os.Stat(filepath.Join(folder, "backups", "none.db")); !os.IsNotExist(err) {
		t.Fatal("a copy that failed was left on the disk")
	}
	if err := copyFile(source, filepath.Join(folder, "no-such-folder", "copy.db")); err == nil {
		t.Fatal("a copy into a missing folder was reported as made")
	}
}

// TestMigrateCopiesTheDatabaseFirst: with a migration pending, the SQLite file is copied whole into backups before
// its structure changes, whatever the migration then does.
func TestMigrateCopiesTheDatabaseFirst(t *testing.T) {
	folder := t.TempDir()
	db, err := Open("sqlite:///" + filepath.ToSlash(filepath.Join(folder, "local.db")))
	if err != nil {
		t.Fatal(err)
	}
	defer db.SQL.Close()
	if _, err := db.Migrate(); err != nil {
		t.Fatal(err)
	}
	// The last migration is made to look not applied yet.
	if err := db.InTx(func(tx *Tx) error {
		_, err := tx.Exec("DELETE FROM schema_version WHERE version=(SELECT max(version) FROM schema_version)")
		return err
	}); err != nil {
		t.Fatal(err)
	}
	before, err := os.ReadFile(filepath.Join(folder, "local.db"))
	if err != nil {
		t.Fatal(err)
	}
	_, _ = db.Migrate() // applied again, the last migration may refuse; the copy is made before it runs
	copies, err := filepath.Glob(filepath.Join(folder, "backups", "local-schema-*.db"))
	if err != nil || len(copies) != 1 {
		t.Fatalf("copies of the database: %v (%v)", copies, err)
	}
	copied, err := os.ReadFile(copies[0])
	if err != nil || !bytes.Equal(copied, before) {
		t.Fatalf("the copy is not the database as it was before the migration (%d of %d bytes, %v)", len(copied), len(before), err)
	}
}

// TestSplitStatements: the migrations written before dollar-quoted bodies split as they always did, and a function
// body with semicolons at line ends stays one statement.
func TestSplitStatements(t *testing.T) {
	entries, err := migrationFiles.ReadDir("migrations")
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range entries {
		if strings.HasPrefix(entry.Name(), "0018") {
			continue
		}
		script, _ := migrationFiles.ReadFile("migrations/" + entry.Name())
		old := strings.Split(string(script), ";\n")
		got := splitStatements(string(script))
		if strings.Join(old, "|") != strings.Join(got, "|") {
			t.Errorf("%s splits differently than before", entry.Name())
		}
	}
	body := "CREATE FUNCTION f() RETURNS trigger LANGUAGE plpgsql AS $$\nBEGIN\n\tINSERT INTO x VALUES (1);\n\tRETURN NULL;\nEND $$;\n" +
		"DO $go$ BEGIN PERFORM 1;\nEND $go$;\nSELECT $1;\nSELECT 2"
	got := splitStatements(body)
	if len(got) != 4 || !strings.Contains(got[0], "RETURN NULL;\nEND $$") || !strings.HasPrefix(strings.TrimSpace(got[1]), "DO $go$") || strings.TrimSpace(got[3]) != "SELECT 2" {
		t.Fatalf("%q", got)
	}
	script, _ := migrationFiles.ReadFile("migrations/0018_privileged_oversight.postgres.sql")
	for _, statement := range splitStatements(string(script)) {
		if strings.Count(statement, "$$")%2 != 0 {
			t.Errorf("a dollar-quoted body was cut: %q", statement)
		}
	}
}
