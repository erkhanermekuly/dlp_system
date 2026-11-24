package recorder

import (
	"errors"
	"path"
	"sort"
	"strings"
)

// The recorder as the login shell.
//
// With ForceCommand alone sshd starts the wrapper through the user's own shell, which may run the user's startup
// files first and so never reach it. Set as the account's login shell (the link /usr/local/bin/dlp-shell), the
// recorder is what sshd starts: no file of the user is read before it, and it starts the real shell itself, inside
// the recording. The real shell of each account is kept in ShellsFile.

// Paths of the login-shell mode.
const (
	LoginShellPath = "/usr/local/bin/dlp-shell"
	ShellsFile     = "/etc/university-dlp/shells"
	EtcShells      = "/etc/shells"
)

// IsLoginShellName tells whether the program was started as dlp-shell (a login shell is started as "-dlp-shell").
func IsLoginShellName(argv0 string) bool {
	return strings.TrimPrefix(path.Base(argv0), "-") == "dlp-shell"
}

// ShellTable maps accounts to their real shells; "*" is the default.
type ShellTable map[string]string

// ParseShells reads ShellsFile: "account shell" per line, # for comments.
func ParseShells(text string) ShellTable {
	table := ShellTable{}
	for _, line := range strings.Split(text, "\n") {
		if i := strings.IndexByte(line, '#'); i >= 0 {
			line = line[:i]
		}
		fields := strings.Fields(line)
		if len(fields) == 2 && strings.HasPrefix(fields[1], "/") {
			table[fields[0]] = fields[1]
		}
	}
	return table
}

// Format writes the table back, the default first.
func (t ShellTable) Format() string {
	var b strings.Builder
	b.WriteString("# University DLP: the real shell of each account whose login shell is " + LoginShellPath + ".\n")
	b.WriteString("# Kept by \"dlp-session-recorder login-shell\"; \"*\" is the shell of accounts not listed.\n")
	if shell, ok := t["*"]; ok {
		b.WriteString("* " + shell + "\n")
	}
	names := make([]string, 0, len(t))
	for name := range t {
		if name != "*" {
			names = append(names, name)
		}
	}
	sort.Strings(names)
	for _, name := range names {
		b.WriteString(name + " " + t[name] + "\n")
	}
	return b.String()
}

// notRecorder tells whether a shell is a real one and not the recorder itself (which would start itself forever).
func notRecorder(shell string) bool {
	base := path.Base(shell)
	return shell != "" && base != "dlp-shell" && base != "dlp-session-recorder"
}

// RealShell picks the shell to start for an account: its own entry, the default entry, then bash, then sh.
func RealShell(t ShellTable, username string, usable func(string) bool) string {
	for _, candidate := range []string{t[username], t["*"], "/bin/bash", "/usr/bin/bash", "/bin/sh"} {
		if notRecorder(candidate) && usable(candidate) {
			return candidate
		}
	}
	return "/bin/sh"
}

// ForcedWrapper recognises sshd's ForceCommand of the recorder ("/usr/local/bin/dlp-session-recorder shell
// [--fail-closed] [--sftp-server PATH] [--socket PATH]") and returns its options; ok is false for any other command.
func ForcedWrapper(command string) (o ShellOptions, ok bool, err error) {
	words, plain := plainWords(command)
	if !plain || len(words) < 2 || path.Base(words[0]) != "dlp-session-recorder" || words[1] != "shell" {
		return ShellOptions{}, false, nil
	}
	for i := 2; i < len(words); i++ {
		switch w := words[i]; {
		case w == "--fail-closed" || w == "-fail-closed":
			o.FailClosed = true
		case (w == "--sftp-server" || w == "-sftp-server" || w == "--socket" || w == "-socket") && i+1 < len(words):
			if strings.HasSuffix(w, "socket") {
				o.Socket = words[i+1]
			} else {
				o.SFTPServer = words[i+1]
			}
			i++
		default:
			return ShellOptions{}, true, errors.New("unknown option of the wrapper: " + w)
		}
	}
	return o, true, nil
}

// LoginShellCall is what sshd (or login, su) asked of dlp-shell.
type LoginShellCall struct {
	Login   bool   // started as a login shell ("-dlp-shell") without a command
	Command string // the argument of -c; "" for none
	Args    []string
}

// ParseLoginShellCall reads the arguments of dlp-shell the way a shell would: "-c COMMAND" or nothing.
func ParseLoginShellCall(argv []string) LoginShellCall {
	call := LoginShellCall{Login: len(argv) > 0 && strings.HasPrefix(path.Base(argv[0]), "-")}
	if len(argv) > 1 {
		call.Args = argv[1:]
	}
	if len(argv) >= 3 && argv[1] == "-c" {
		call.Command = argv[2]
	}
	return call
}

// LoginAccounts picks from /etc/passwd the accounts that people log in with: root and the accounts from minUID up,
// whose shell is a real one. Service accounts and accounts without a shell are left alone.
func LoginAccounts(passwd string, minUID int) []string {
	out := []string{}
	for _, line := range strings.Split(passwd, "\n") {
		fields := strings.Split(line, ":")
		if len(fields) != 7 {
			continue
		}
		uid := -1
		if n, err := atoiStrict(fields[2]); err == nil {
			uid = n
		}
		if (uid == 0 || (uid >= minUID && uid < 60000)) && !AccountShellBlocked(fields[6]) {
			out = append(out, fields[0])
		}
	}
	return out
}

func atoiStrict(s string) (int, error) {
	n := 0
	if s == "" {
		return 0, errors.New("empty")
	}
	for _, c := range s {
		if c < '0' || c > '9' {
			return 0, errors.New("not a number")
		}
		n = n*10 + int(c-'0')
		if n > 1<<30 {
			return 0, errors.New("too large")
		}
	}
	return n, nil
}

// MinUID reads UID_MIN from /etc/login.defs (1000 when it is not there).
func MinUID(loginDefs string) int {
	for _, line := range strings.Split(loginDefs, "\n") {
		fields := strings.Fields(line)
		if len(fields) == 2 && fields[0] == "UID_MIN" {
			if n, err := atoiStrict(fields[1]); err == nil {
				return n
			}
		}
	}
	return 1000
}

// WithShell adds a shell to the text of /etc/shells if it is not there.
func WithShell(etcShells, shell string) (string, bool) {
	for _, line := range strings.Split(etcShells, "\n") {
		if strings.TrimSpace(line) == shell {
			return etcShells, false
		}
	}
	if etcShells != "" && !strings.HasSuffix(etcShells, "\n") {
		etcShells += "\n"
	}
	return etcShells + shell + "\n", true
}
