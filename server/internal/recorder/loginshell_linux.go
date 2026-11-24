//go:build linux

package recorder

import (
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/user"
	"path"
	"strings"
	"syscall"
)

const defaultSocket = "/run/university-dlp/recorder.sock"

func usableShell(p string) bool {
	info, err := os.Stat(p)
	return err == nil && !info.IsDir() && info.Mode()&0o111 != 0
}

func currentAccount() string {
	for _, name := range []string{"USER", "LOGNAME"} {
		if v := os.Getenv(name); v != "" {
			return v
		}
	}
	if u, err := user.Current(); err == nil {
		return u.Username
	}
	return ""
}

// execShell replaces dlp-shell with the real shell, with the same arguments; a login shell stays a login shell.
func execShell(real string, call LoginShellCall) int {
	argv0 := path.Base(real)
	if call.Login {
		argv0 = "-" + argv0
	}
	_ = os.Setenv("SHELL", real)
	err := syscall.Exec(real, append([]string{argv0}, call.Args...), os.Environ())
	fmt.Fprintln(os.Stderr, "dlp-shell:", real+":", err)
	return 127
}

// RunLoginShell is dlp-shell. Logins over SSH go through the recorder; anything else (the local console, su, sudo -i,
// cron) gets the real shell at once. It never keeps anyone out: should anything fail, the real shell is started.
func RunLoginShell(argv []string) (status int) {
	call := ParseLoginShellCall(argv)
	table := ShellTable{}
	if raw, err := os.ReadFile(ShellsFile); err == nil {
		table = ParseShells(string(raw))
	}
	real := RealShell(table, currentAccount(), usableShell)
	defer func() {
		if recover() != nil {
			status = execShell(real, call)
		}
	}()
	if os.Getenv("SSH_CONNECTION") == "" {
		return execShell(real, call)
	}
	o := ShellOptions{Socket: defaultSocket}
	if call.Command != "" {
		forced, isWrapper, err := ForcedWrapper(call.Command)
		if isWrapper {
			// sshd's ForceCommand: the client's own command is in SSH_ORIGINAL_COMMAND already.
			if err != nil {
				warn("dlp-shell: " + err.Error() + "; the options are ignored")
			}
			if forced.Socket != "" {
				o.Socket = forced.Socket
			}
			o.FailClosed, o.SFTPServer = forced.FailClosed, forced.SFTPServer
		} else {
			// No ForceCommand: the command is the client's own.
			_ = os.Setenv("SSH_ORIGINAL_COMMAND", call.Command)
		}
	} else if len(call.Args) > 0 {
		// Called with arguments that are not "-c COMMAND" (a script, an option): this is not sshd.
		return execShell(real, call)
	}
	_ = os.Setenv("SHELL", real)
	return RunShell(o)
}

// LoginShellCommand is "dlp-session-recorder login-shell enable|disable|status [--all | ACCOUNT...]".
func LoginShellCommand(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprintln(stderr, "usage: dlp-session-recorder login-shell enable|disable|status [--all | ACCOUNT...]")
		return 2
	}
	if os.Geteuid() != 0 && args[0] != "status" {
		fmt.Fprintln(stderr, "dlp-session-recorder: login-shell must run as root")
		return 1
	}
	passwd, err := os.ReadFile("/etc/passwd")
	if err != nil {
		fmt.Fprintln(stderr, "dlp-session-recorder:", err)
		return 1
	}
	table := ShellTable{}
	if raw, err := os.ReadFile(ShellsFile); err == nil {
		table = ParseShells(string(raw))
	}
	shells := map[string]string{}
	for _, line := range strings.Split(string(passwd), "\n") {
		if f := strings.Split(line, ":"); len(f) == 7 {
			shells[f[0]] = f[6]
		}
	}
	accounts := args[1:]
	if len(accounts) == 1 && accounts[0] == "--all" {
		defs, _ := os.ReadFile("/etc/login.defs")
		accounts = LoginAccounts(string(passwd), MinUID(string(defs)))
	}
	switch args[0] {
	case "status":
		for _, line := range strings.Split(string(passwd), "\n") {
			f := strings.Split(line, ":")
			if len(f) != 7 || AccountShellBlocked(f[6]) {
				continue
			}
			if f[6] == LoginShellPath {
				fmt.Fprintf(stdout, "%-24s recorded (dlp-shell), real shell %s\n", f[0], RealShell(table, f[0], usableShell))
			} else {
				fmt.Fprintf(stdout, "%-24s own shell %s: startup files run before the recorder\n", f[0], f[6])
			}
		}
		return 0
	case "enable":
		if len(accounts) == 0 {
			fmt.Fprintln(stderr, "dlp-session-recorder: name the accounts or give --all")
			return 2
		}
		if err := installLoginShell(); err != nil {
			fmt.Fprintln(stderr, "dlp-session-recorder:", err)
			return 1
		}
		if _, ok := table["*"]; !ok {
			table["*"] = "/bin/bash"
		}
		code := 0
		for _, name := range accounts {
			shell, known := shells[name]
			switch {
			case !known:
				fmt.Fprintf(stderr, "%s: not in /etc/passwd (a directory account: see the README, override_shell of SSSD)\n", name)
				code = 1
				continue
			case shell == LoginShellPath:
				fmt.Fprintf(stdout, "%s: already recorded\n", name)
				continue
			case AccountShellBlocked(shell):
				fmt.Fprintf(stdout, "%s: has no shell (%s), left alone\n", name, shell)
				continue
			}
			table[name] = shell
			if err := writeShells(table); err != nil {
				fmt.Fprintln(stderr, "dlp-session-recorder:", err)
				return 1
			}
			if err := setShell(name, LoginShellPath); err != nil {
				fmt.Fprintf(stderr, "%s: %v\n", name, err)
				code = 1
				continue
			}
			fmt.Fprintf(stdout, "%s: login shell %s, real shell %s\n", name, LoginShellPath, shell)
		}
		return code
	case "disable":
		if len(accounts) == 0 {
			fmt.Fprintln(stderr, "dlp-session-recorder: name the accounts or give --all")
			return 2
		}
		if len(args) == 2 && args[1] == "--all" {
			accounts = nil
			for name, shell := range shells {
				if shell == LoginShellPath {
					accounts = append(accounts, name)
				}
			}
		}
		code := 0
		for _, name := range accounts {
			if shells[name] != LoginShellPath {
				fmt.Fprintf(stdout, "%s: not recorded through dlp-shell\n", name)
				continue
			}
			real := RealShell(table, name, usableShell)
			if err := setShell(name, real); err != nil {
				fmt.Fprintf(stderr, "%s: %v\n", name, err)
				code = 1
				continue
			}
			delete(table, name)
			fmt.Fprintf(stdout, "%s: login shell %s again\n", name, real)
		}
		if err := writeShells(table); err != nil {
			fmt.Fprintln(stderr, "dlp-session-recorder:", err)
			return 1
		}
		return code
	}
	fmt.Fprintln(stderr, "dlp-session-recorder: login-shell enable|disable|status")
	return 2
}

// installLoginShell makes /usr/local/bin/dlp-shell a link to this program and lists it in /etc/shells.
func installLoginShell() error {
	self, err := os.Executable()
	if err != nil {
		return err
	}
	if target, err := os.Readlink(LoginShellPath); err != nil || target != self {
		_ = os.Remove(LoginShellPath)
		if err := os.Symlink(self, LoginShellPath); err != nil {
			return err
		}
	}
	raw, err := os.ReadFile(EtcShells)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if text, changed := WithShell(string(raw), LoginShellPath); changed {
		return WriteFileAtomic(EtcShells, []byte(text), 0o644)
	}
	return nil
}

func writeShells(t ShellTable) error {
	if err := os.MkdirAll(path.Dir(ShellsFile), 0o755); err != nil {
		return err
	}
	return WriteFileAtomic(ShellsFile, []byte(t.Format()), 0o644)
}

func setShell(account, shell string) error {
	for _, tool := range []string{"usermod", "chsh"} {
		if p, err := exec.LookPath(tool); err == nil {
			out, err := exec.Command(p, "-s", shell, account).CombinedOutput()
			if err != nil {
				return fmt.Errorf("%s: %v: %s", tool, err, strings.TrimSpace(string(out)))
			}
			return nil
		}
	}
	return errors.New("neither usermod nor chsh found")
}
