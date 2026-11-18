package core

import (
	"strings"
	"testing"
)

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
