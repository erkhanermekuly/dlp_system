//go:build !linux

package main

import (
	"fmt"
	"io"
	"os"
	"time"

	"universitydlp/internal/recorder"
)

// The recorder works on Linux servers. Elsewhere the command builds (so its portable parts are tested)
// and only enroll and status do anything.

func isRoot() bool { return true }

func giveToService(string) error { return nil }

func reachable(string) string { return "not available on this system" }

type daemonOptions struct {
	identity, state, socket string
	maxBytes                int64
	maxAge                  time.Duration
}

func daemon(_ daemonOptions, stderr io.Writer) int {
	fmt.Fprintln(stderr, "dlp-session-recorder: the daemon runs on Linux only")
	return 1
}

func pam(recorder.PAMOptions) int { return 0 }

func loginShell([]string) int {
	fmt.Fprintln(os.Stderr, "dlp-shell: Linux only")
	return 1
}

func loginShellCommand(_ []string, _, stderr io.Writer) int {
	fmt.Fprintln(stderr, "dlp-session-recorder: login-shell is for Linux servers")
	return 1
}

func shell(recorder.ShellOptions) int {
	fmt.Fprintln(os.Stderr, "dlp-session-recorder: the shell wrapper runs on Linux only")
	return 1
}
