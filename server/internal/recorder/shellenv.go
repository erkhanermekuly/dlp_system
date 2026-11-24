package recorder

import (
	"encoding/json"
	"errors"
	"net"
	"os"
	"path"
	"path/filepath"
	"strings"
	"time"
)

// ShellOptions configure the wrapper that sshd runs as ForceCommand.
type ShellOptions struct {
	Socket     string
	FailClosed bool   // refuse the login when the daemon cannot be reached
	SFTPServer string // sftp-server to run in place of internal-sftp; found automatically when empty
}

// ClientAddress is the address the SSH client connected from, as sshd passed it in SSH_CONNECTION
// ("client port server port") or the older SSH_CLIENT ("client port server-port").
func ClientAddress(getenv func(string) string) string {
	for _, name := range []string{"SSH_CONNECTION", "SSH_CLIENT"} {
		if fields := strings.Fields(getenv(name)); len(fields) > 0 {
			if ip := net.ParseIP(fields[0]); ip != nil {
				return ip.String()
			}
		}
	}
	return ""
}

// SFTPServers are the usual places of OpenSSH's sftp-server: Debian and Ubuntu, RHEL and Fedora, Arch, SUSE, others.
var SFTPServers = []string{
	"/usr/lib/openssh/sftp-server",
	"/usr/libexec/openssh/sftp-server",
	"/usr/lib/ssh/sftp-server",
	"/usr/libexec/ssh/sftp-server",
	"/usr/lib/misc/sftp-server",
	"/usr/libexec/sftp-server",
}

// FindSFTPServer returns the first sftp-server that exists, or "".
func FindSFTPServer(exists func(string) bool) string {
	for _, candidate := range SFTPServers {
		if exists(candidate) {
			return candidate
		}
	}
	return ""
}

// Kinds of what a login runs.
const (
	KindLogin    = "login"    // the login shell
	KindCommand  = "command"  // a command the client asked for
	KindSFTP     = "sftp"     // the SFTP subsystem
	KindTransfer = "transfer" // scp or rsync in server mode
)

// Plan is the program the wrapper starts for the login.
type Plan struct {
	Path    string   // executable
	Args    []string // argv, argv[0] included
	Kind    string   // KindLogin, KindCommand, KindSFTP, KindTransfer
	Command string   // what the client asked for ("" for the login shell)
	SFTP    bool     // the SFTP subsystem
}

// Transfer tells whether a login moves files rather than shows anything: its output is protocol data, so it is not
// recorded, only the command and, for SFTP, the file operations.
func (p Plan) Transfer() bool { return p.Kind == KindSFTP || p.Kind == KindTransfer }

// shellSpecial are the characters with which a command line stops being one plain program call.
const shellSpecial = "\"'`$;&|<>(){}[]*?~!#\\\n\r\t"

// plainWords splits a command line that the shell would run as a single program with literal arguments; ok is false
// for anything else (variables, redirections, several commands, quoting).
func plainWords(command string) (words []string, ok bool) {
	if strings.ContainsAny(command, shellSpecial) {
		return nil, false
	}
	words = strings.Fields(command)
	return words, len(words) > 0
}

// fileTransfer recognises scp and rsync started by their clients in server mode, and nothing that merely resembles
// them: "rsync --server; bash -i" is a command like any other.
func fileTransfer(command string) bool {
	words, ok := plainWords(command)
	if !ok || len(words) < 2 {
		return false
	}
	switch path.Base(words[0]) {
	case "scp":
		for _, w := range words[1:] {
			if w == "-t" || w == "-f" {
				return true
			}
		}
	case "rsync":
		return words[1] == "--server"
	}
	return false
}

// sftpArgs runs sftp-server with its log of file operations on stderr (-e), where the wrapper takes it, at level INFO
// unless the configuration asked for a level of its own.
func sftpArgs(server string, given []string) []string {
	args := append([]string{server}, given...)
	level := false
	for _, a := range given {
		if a == "-l" || strings.HasPrefix(a, "-l") {
			level = true
		}
	}
	if !level {
		args = append(args, "-l", "INFO")
	}
	return append(args, "-e")
}

// PlanCommand decides what to run, the way sshd would without ForceCommand: the login shell ("-bash") when the client
// asked for none, otherwise the requested command through the user's shell with -c. sshd's built-in SFTP server
// ("internal-sftp") cannot run under ForceCommand, so it is replaced with the standalone sftp-server, which takes
// the same options; an sftp-server named by the configuration is started directly as well, so that its log of file
// operations can be taken.
func PlanCommand(shell, original, sftpServer string) (Plan, error) {
	if shell == "" {
		shell = "/bin/sh"
	}
	base := path.Base(shell)
	original = strings.TrimSpace(original) // sshd passes the subsystem command with a trailing space
	fields := strings.Fields(original)
	if len(fields) == 0 {
		return Plan{Path: shell, Args: []string{"-" + base}, Kind: KindLogin}, nil
	}
	if words, ok := plainWords(original); ok {
		switch {
		case words[0] == "internal-sftp":
			if sftpServer == "" {
				return Plan{}, errors.New("SFTP requested but no sftp-server found; give its path with --sftp-server")
			}
			return Plan{Path: sftpServer, Args: sftpArgs(sftpServer, words[1:]), Kind: KindSFTP, Command: original, SFTP: true}, nil
		case path.Base(words[0]) == "sftp-server" && strings.HasPrefix(words[0], "/"):
			return Plan{Path: words[0], Args: sftpArgs(words[0], words[1:]), Kind: KindSFTP, Command: original, SFTP: true}, nil
		}
	}
	kind := KindCommand
	if fileTransfer(original) {
		kind = KindTransfer
	}
	return Plan{Path: shell, Args: []string{base, "-c", original}, Kind: kind, Command: original}, nil
}

// ReadStatus reads the status the daemon saved.
func ReadStatus(path string) (*Status, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var s Status
	if err := json.Unmarshal(raw, &s); err != nil {
		return nil, err
	}
	return &s, nil
}

// SpoolUsage measures a spool without changing it: bytes and number of parts, number of sessions, oldest part.
func SpoolUsage(dir string) (bytes int64, parts, sessions int, oldest time.Time, err error) {
	entries, err := os.ReadDir(filepath.Join(dir, "parts"))
	if err != nil {
		return 0, 0, 0, time.Time{}, err
	}
	for _, entry := range entries {
		file, ok := parsePartName(entry.Name())
		if !ok {
			continue
		}
		if info, err := entry.Info(); err == nil {
			bytes += info.Size()
		}
		if parts == 0 || file.Taken.Before(oldest) {
			oldest = file.Taken
		}
		parts++
	}
	states, err := os.ReadDir(filepath.Join(dir, "sessions"))
	if err != nil {
		return bytes, parts, 0, oldest, err
	}
	for _, entry := range states {
		if strings.HasSuffix(entry.Name(), ".json") {
			sessions++
		}
	}
	return bytes, parts, sessions, oldest, nil
}
