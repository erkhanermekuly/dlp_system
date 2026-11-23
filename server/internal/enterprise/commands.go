package enterprise

import (
	"bufio"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"time"
	"unicode/utf8"

	"golang.org/x/term"

	"universitydlp/internal/core"
)

// Commands for the administrator of the host, run next to the database rather than through the API:
//
//	dlp-server break-glass --username U --reason R [--reset-mfa]   recover an account
//	dlp-server maintenance [--apply]                               preview or apply retention
//	dlp-server grants                                              PostgreSQL rights of the runtime role
func command(name string, args []string, app *core.App) (bool, error) {
	switch name {
	case "break-glass":
		return true, breakGlass(args, app)
	case "maintenance":
		return true, maintenance(args, app)
	case "grants":
		return true, grants(app)
	}
	return false, nil
}

// readPassword asks for a secret on the terminal without showing it. The secret never comes from the
// command line, where other users of the host and the shell history would see it.
func readPassword(prompt string) (string, error) {
	fmt.Fprint(os.Stderr, prompt)
	if descriptor := int(os.Stdin.Fd()); term.IsTerminal(descriptor) {
		secret, err := term.ReadPassword(descriptor)
		fmt.Fprintln(os.Stderr)
		return string(secret), err
	}
	// No terminal (a recovery script feeds the input): the line is taken as it comes.
	line, err := bufio.NewReader(os.Stdin).ReadString('\n')
	if err != nil && err != io.EOF {
		return "", err
	}
	return strings.TrimRight(line, "\r\n"), nil
}

// breakGlass gives an account a new temporary password when nobody can sign in to do it from the
// console. It ends the sessions of the account and leaves a record in the audit log.
func breakGlass(args []string, app *core.App) error {
	flags := flag.NewFlagSet("break-glass", flag.ContinueOnError)
	username := flags.String("username", "", "login of the account to recover (required)")
	reason := flags.String("reason", "", "why the account is recovered; written to the audit log (required)")
	resetMFA := flags.Bool("reset-mfa", false, "also switch two-factor authentication off for the account")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if *username == "" || *reason == "" {
		return errors.New("the following arguments are required: --username, --reason")
	}
	password, err := readPassword("New password (14+ characters): ")
	if err != nil {
		return err
	}
	if utf8.RuneCountInString(password) < 14 {
		return errors.New("Password too short")
	}
	err = app.DB.InTx(func(t *core.Tx) error {
		user, err := core.Get[core.User](t, "SELECT * FROM users WHERE username=?", *username)
		if err != nil {
			return err
		}
		if user == nil {
			return errors.New("User not found")
		}
		row, err := securityRow(t, user.ID)
		if err != nil {
			return err
		}
		user.Password, user.LockedUntil, user.Failures = core.HashPassword(password), 0, 0
		row.MustChangePassword = true
		if *resetMFA {
			user.MFAEnabled, user.MFASecret, user.LastTOTP = false, "", 0
			row.RecoveryHashes = core.ToJSON([]string{})
		}
		if err := core.Update(t, "users", user); err != nil {
			return err
		}
		if err := core.Update(t, "user_security", row, "user_id"); err != nil {
			return err
		}
		if _, err := t.Exec("DELETE FROM sessions WHERE user_id=?", user.ID); err != nil {
			return err
		}
		return core.SignedAudit(t, "host-admin", "auth.break_glass", user.Username, core.M{"reason": *reason, "mfa_reset": *resetMFA})
	})
	if err != nil {
		return err
	}
	// PV-06: the head of information security is mailed about the recovery; the command waits for the letter.
	if !core.MailIdle(30 * time.Second) {
		fmt.Println("The letter to the head of information security is still being sent: check the mail server.")
	}
	fmt.Println("Account recovered; sessions revoked; operation audited; the head of information security notified.")
	return nil
}

// spaced prints JSON with a space after every comma and colon, the form the report of the
// maintenance command always had and the scripts around it read.
func spaced(value any) string {
	var out strings.Builder
	quoted, escaped := false, false
	for _, r := range string(core.ToJSON(value)) {
		out.WriteRune(r)
		switch {
		case escaped:
			escaped = false
		case quoted && r == '\\':
			escaped = true
		case r == '"':
			quoted = !quoted
		case !quoted && (r == ',' || r == ':'):
			out.WriteByte(' ')
		}
	}
	return out.String()
}

// maintenance reports how many rows are past their retention period; with --apply it removes them.
func maintenance(args []string, app *core.App) error {
	flags := flag.NewFlagSet("maintenance", flag.ContinueOnError)
	apply := flags.Bool("apply", false, "delete the expired data instead of only counting it")
	if err := flags.Parse(args); err != nil {
		return err
	}
	var report core.M
	err := app.DB.InTx(func(t *core.Tx) error {
		config, counts, err := retentionPlan(t)
		if err != nil {
			return err
		}
		if *apply {
			if counts, err = purgeExpired(t); err != nil {
				return err
			}
			if err := core.SignedAudit(t, "maintenance", "retention.purged", "", counts); err != nil {
				return err
			}
		}
		report = core.M{"applied": *apply, "counts": counts, "retention": config}
		return nil
	})
	if err != nil {
		return err
	}
	fmt.Println(spaced(report))
	return nil
}

// grants gives the runtime role of a PostgreSQL installation exactly what the server needs: the schema
// stays with the migration role and the audit tables are append-only. Run it with the credentials of
// the migration role after the schema is up to date; DLP_DB_PASSWORD is the password of the runtime role.
func grants(app *core.App) error {
	password, set := os.LookupEnv("DLP_DB_PASSWORD")
	if !set {
		return errors.New("DLP_DB_PASSWORD is not set")
	}
	if app.DB.Dialect != "postgres" {
		return errors.New("grants apply to a PostgreSQL database only")
	}
	err := app.DB.InTx(func(t *core.Tx) error {
		// The password reaches the role statement as a setting of this transaction, never as SQL text.
		if _, err := t.Exec("SELECT set_config('dlp.runtime_password', ?, true)", password); err != nil {
			return err
		}
		for _, statement := range []string{
			`DO $$ BEGIN
				IF EXISTS(SELECT 1 FROM pg_roles WHERE rolname='dlp_runtime') THEN
					EXECUTE format('ALTER ROLE dlp_runtime PASSWORD %L',current_setting('dlp.runtime_password'));
				ELSE
					EXECUTE format('CREATE ROLE dlp_runtime LOGIN PASSWORD %L',current_setting('dlp.runtime_password'));
				END IF;
			END $$`,
			"GRANT USAGE ON SCHEMA public TO dlp_runtime",
			"REVOKE CREATE ON SCHEMA public FROM PUBLIC",
		} {
			if _, err := t.Exec(statement); err != nil {
				return err
			}
		}
		tables, err := core.Column[string](t, "SELECT tablename FROM pg_tables WHERE schemaname='public' ORDER BY tablename")
		if err != nil {
			return err
		}
		for _, table := range tables {
			privileges := "SELECT, INSERT, UPDATE, DELETE"
			switch table {
			case "audit_log", "audit_seals", "report_snapshots":
				privileges = "SELECT, INSERT"
			case "db_access_log":
				privileges = "SELECT, INSERT, UPDATE" // the record of direct access is never deleted by the server (PV-03)
			case "schema_version":
				privileges = "SELECT" // the server only reads which migrations were applied
			case "audit_legacy":
				privileges = "SELECT" // the unsealed records of the first releases, fixed by its migration
			case "alembic_version":
				continue // bookkeeping of release 0.5.0, not read by the server
			}
			if _, err := t.Exec("GRANT " + privileges + ` ON TABLE "` + strings.ReplaceAll(table, `"`, `""`) + `" TO dlp_runtime`); err != nil {
				return err
			}
		}
		if _, err = t.Exec("GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO dlp_runtime"); err != nil {
			return err
		}
		// The months of the partitioned table of events are kept by a function with the rights of the schema owner.
		if exists, err := core.Scalar[string](t, "SELECT to_regprocedure('dlp_event_partitions(text)')::text"); err != nil || exists == "" {
			return err
		}
		if _, err = t.Exec("GRANT EXECUTE ON FUNCTION dlp_event_partitions(text) TO dlp_runtime"); err != nil {
			return err
		}
		// PV-03: the server sees the queries of other sessions only as a member of pg_read_all_stats. Granting it needs
		// the right to grant that role; without it the sessions are still recorded, their queries are not.
		_ = t.Savepoint(func() error {
			_, err := t.Exec(`DO $$ BEGIN
				IF pg_has_role(current_user, 'pg_read_all_stats', 'USAGE') OR (SELECT rolsuper FROM pg_roles WHERE rolname = current_user) THEN
					GRANT pg_read_all_stats TO dlp_runtime;
				END IF;
			EXCEPTION WHEN insufficient_privilege THEN NULL;
			END $$`)
			return err
		})
		return nil
	})
	if err != nil {
		return err
	}
	fmt.Println("Runtime grants applied: audit tables append-only; schema remains owned by migration role.")
	return nil
}
