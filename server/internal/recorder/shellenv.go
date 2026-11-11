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

// Plan is the program the wrapper starts for the login.
type Plan struct {
	Path string   // executable
	Args []string // argv, argv[0] included
	SFTP bool     // the SFTP subsystem
}

// PlanCommand decides what to run, the way sshd would without ForceCommand: the login shell ("-bash") when the client
// asked for none, otherwise the requested command through the user's shell with -c. sshd's built-in SFTP server
// ("internal-sftp") cannot run under ForceCommand, so it is replaced with the standalone sftp-server, which takes
// the same options.
func PlanCommand(shell, original, sftpServer string) (Plan, error) {
	if shell == "" {
		shell = "/bin/sh"
	}
	base := path.Base(shell)
	fields := strings.Fields(original)
	switch {
	case len(fields) == 0:
		return Plan{Path: shell, Args: []string{"-" + base}}, nil
	case fields[0] == "internal-sftp":
		if sftpServer == "" {
			return Plan{}, errors.New("SFTP requested but no sftp-server found; give its path with --sftp-server")
		}
		return Plan{Path: sftpServer, Args: append([]string{sftpServer}, fields[1:]...), SFTP: true}, nil
	}
	return Plan{Path: shell, Args: []string{base, "-c", original}, SFTP: path.Base(fields[0]) == "sftp-server"}, nil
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
