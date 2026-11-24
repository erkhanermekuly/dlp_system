// dlp-session-recorder records SSH sessions on a protected Linux server for University DLP
// (docs/server-sessions.md, deployment/linux/README.md). Only what the terminal displayed is recorded, never the keyboard.
//
//	dlp-session-recorder enroll --server https://dlp.example --token TOKEN [--hostname H] [--ca FILE]
//	dlp-session-recorder daemon            the service: talks to the server, keeps the spool, serves the socket
//	dlp-session-recorder shell [--fail-closed] [--sftp-server PATH]
//	                                       sshd's ForceCommand; runs as the logged-in user
//	dlp-session-recorder pam               pam_exec hook of sshd; runs as root, tells the daemon of every SSH login
//	dlp-session-recorder login-shell enable|disable|status [--all | ACCOUNT...]
//	                                       make the recorder the login shell of accounts (dlp-shell)
//	dlp-session-recorder status            registration, last contact, spool
//	dlp-session-recorder version
//
// Started under the name dlp-shell (a link to this program), it is a login shell: see recorder.RunLoginShell.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"universitydlp/internal/recorder"
)

const (
	defaultIdentity = "/etc/university-dlp/recorder.json"
	defaultState    = "/var/lib/university-dlp/recorder"
	defaultSocket   = "/run/university-dlp/recorder.sock"
	serviceAccount  = "dlp-recorder"
)

func main() {
	if recorder.IsLoginShellName(os.Args[0]) {
		os.Exit(loginShell(os.Args))
	}
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func usage(w io.Writer) {
	fmt.Fprintln(w, "usage: dlp-session-recorder enroll|daemon|shell|pam|login-shell|status|version [options]")
}

func run(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		usage(stderr)
		return 2
	}
	command, rest := args[0], args[1:]
	flags := flag.NewFlagSet("dlp-session-recorder "+command, flag.ContinueOnError)
	flags.SetOutput(stderr)
	identity := flags.String("identity", defaultIdentity, "registration file")
	state := flags.String("state-dir", defaultState, "directory of the spool and the status")
	socket := flags.String("socket", defaultSocket, "socket of the daemon")
	parse := func() bool {
		if err := flags.Parse(rest); err != nil {
			return false
		}
		if flags.NArg() > 0 {
			fmt.Fprintln(stderr, "dlp-session-recorder: unexpected arguments:", strings.Join(flags.Args(), " "))
			return false
		}
		return true
	}
	switch command {
	case "enroll":
		server := flags.String("server", "", "address of the DLP server, https://...")
		token := flags.String("token", "", "one-time enrollment token (or DLP_ENROLLMENT_TOKEN)")
		hostname := flags.String("hostname", "", "name of this server in the device registry (default: the host name)")
		ca := flags.String("ca", "", "PEM file of a certificate authority to trust besides the system ones")
		if !parse() {
			return 2
		}
		return enroll(*server, *token, *hostname, *ca, *identity, stdout, stderr)
	case "daemon":
		maxMB := flags.Int("spool-max-mb", 500, "most megabytes of unsent recording kept")
		maxDays := flags.Int("spool-max-days", 7, "days an unsent part is kept")
		if !parse() {
			return 2
		}
		if *maxMB < 1 || *maxDays < 1 {
			fmt.Fprintln(stderr, "dlp-session-recorder: spool limits must be positive")
			return 2
		}
		return daemon(daemonOptions{identity: *identity, state: *state, socket: *socket,
			maxBytes: int64(*maxMB) << 20, maxAge: time.Duration(*maxDays) * 24 * time.Hour}, stderr)
	case "shell":
		failClosed := flags.Bool("fail-closed", false, "refuse the login when the daemon is not running")
		sftp := flags.String("sftp-server", "", "sftp-server to run for SFTP (default: found in the usual places)")
		if !parse() {
			return 2
		}
		return shell(recorder.ShellOptions{Socket: *socket, FailClosed: *failClosed, SFTPServer: *sftp})
	case "pam":
		sshd := flags.String("sshd", "/usr/sbin/sshd", "sshd, asked for the effective settings of the account (\"\" not to ask)")
		if !parse() {
			return 0 // never fail a login over the hook's arguments
		}
		return pam(recorder.PAMOptions{Socket: *socket, Queue: filepath.Join(*state, "pam-queue"), Sshd: *sshd, Account: serviceAccount})
	case "login-shell":
		return loginShellCommand(rest, stdout, stderr)
	case "status":
		if !parse() {
			return 2
		}
		return status(*identity, *state, *socket, stdout, stderr)
	case "version", "--version", "-v":
		fmt.Fprintln(stdout, "dlp-session-recorder", recorder.Version)
		return 0
	case "help", "--help", "-h":
		usage(stdout)
		return 0
	}
	usage(stderr)
	return 2
}

func enroll(server, token, hostname, ca, identity string, stdout, stderr io.Writer) int {
	if !isRoot() {
		fmt.Fprintln(stderr, "dlp-session-recorder: enroll must run as root")
		return 1
	}
	if token == "" {
		token = os.Getenv("DLP_ENROLLMENT_TOKEN")
	}
	if server == "" || token == "" {
		fmt.Fprintln(stderr, "dlp-session-recorder: --server and --token (or DLP_ENROLLMENT_TOKEN) are required")
		return 2
	}
	if hostname == "" {
		hostname, _ = os.Hostname()
	}
	if ca != "" {
		if absolute, err := filepath.Abs(ca); err == nil {
			ca = absolute
		}
		if hiddenFromService(ca) {
			fmt.Fprintln(stderr, "dlp-session-recorder: the service cannot read "+ca+" (home and temporary folders are closed to it); copy the file to /etc/university-dlp/ and give that path")
			return 2
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	id, err := recorder.Enroll(ctx, server, token, hostname, osName(), ca, identity)
	if err != nil {
		if status := recorder.StatusOf(err); status == 401 || status == 409 {
			fmt.Fprintln(stderr, "dlp-session-recorder: the server refused the token (expired or already used); create a new one in the console")
		} else {
			fmt.Fprintln(stderr, "dlp-session-recorder: enrollment failed:", err)
		}
		return 1
	}
	if err := giveToService(identity); err != nil {
		fmt.Fprintln(stderr, "dlp-session-recorder: registered, but the file could not be handed to the service account:", err)
		return 1
	}
	fmt.Fprintf(stdout, "registered as %s (device %s); identity saved to %s\n", id.Hostname, id.EndpointID, identity)
	return 0
}

// hiddenFromService tells whether the daemon, sandboxed by its systemd unit (ProtectHome, PrivateTmp), would not see
// a file at this path although enroll, running as root, can read it.
func hiddenFromService(path string) bool {
	path = filepath.ToSlash(filepath.Clean(path))
	for _, closed := range []string{"/home", "/root", "/run/user", "/tmp", "/var/tmp"} {
		if path == closed || strings.HasPrefix(path, closed+"/") {
			return true
		}
	}
	return false
}

// osName describes the system for the device registry, from /etc/os-release.
func osName() string {
	raw, err := os.ReadFile("/etc/os-release")
	if err == nil {
		for _, line := range strings.Split(string(raw), "\n") {
			if value, ok := strings.CutPrefix(line, "PRETTY_NAME="); ok {
				return "Linux " + strings.Trim(value, `"'`)
			}
		}
	}
	return runtime.GOOS
}

func status(identityPath, stateDir, socket string, stdout, stderr io.Writer) int {
	code := 0
	id, err := recorder.LoadIdentity(identityPath)
	if err != nil {
		fmt.Fprintln(stdout, "registration:   none ("+err.Error()+")")
		code = 1
	} else {
		fmt.Fprintf(stdout, "registration:   %s as %s, device %s, since %s\n", id.Server, id.Hostname, id.EndpointID, id.EnrolledAt)
	}
	fmt.Fprintln(stdout, "daemon:        ", reachable(socket))
	st, err := recorder.ReadStatus(filepath.Join(stateDir, "status.json"))
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			fmt.Fprintln(stdout, "server contact: never (the daemon has not run yet)")
		} else {
			fmt.Fprintln(stderr, "dlp-session-recorder:", err)
		}
		code = 1
	} else {
		fmt.Fprintln(stdout, "server contact:", orNever(st.LastContact))
		if st.LastError != "" {
			fmt.Fprintf(stdout, "last error:     %s (%s)\n", st.LastError, st.LastErrorAt)
		}
		fmt.Fprintln(stdout, "recording:     ", describe(st))
		fmt.Fprintf(stdout, "logins:         %d open, %d recorded now\n", st.OpenLogins, st.Recording)
		if st.LastPAM == "" {
			fmt.Fprintln(stdout, "pam:            no login reported since the daemon started (is pam_exec in /etc/pam.d/sshd?)")
		} else {
			fmt.Fprintf(stdout, "pam:            %d logins reported, last at %s; %d connections open; %d logins without the recorder\n",
				st.PamLogins, st.LastPAM, st.PamOpen, st.Unrecorded)
		}
		if st.DroppedParts > 0 || st.RejectedParts > 0 {
			fmt.Fprintf(stdout, "lost parts:     %d (spool full), %d (refused)\n", st.DroppedParts, st.RejectedParts)
		}
		fmt.Fprintln(stdout, "status saved:  ", st.Updated)
	}
	bytes, parts, sessions, oldest, err := recorder.SpoolUsage(filepath.Join(stateDir, "spool"))
	if err != nil {
		fmt.Fprintln(stdout, "spool:          unreadable ("+err.Error()+")")
		code = 1
	} else {
		line := fmt.Sprintf("spool:          %.1f MB in %d parts, %d sessions", float64(bytes)/(1<<20), parts, sessions)
		if parts > 0 {
			line += ", oldest part from " + recorder.Stamp(oldest)
		}
		fmt.Fprintln(stdout, line)
	}
	return code
}

func orNever(value string) string {
	if value == "" {
		return "never"
	}
	return value
}

func describe(st *recorder.Status) string {
	switch {
	case !st.PolicyKnown:
		return "not yet known (no settings received from the server)"
	case st.Sessions == nil:
		return "off: the server records nothing on this machine (not a protected server, recording off, or no signed rules)"
	case st.Sessions.Scope == "privileged":
		return fmt.Sprintf("on for %d privileged accounts", len(st.Sessions.Accounts))
	}
	return "on for every SSH login"
}
