//go:build linux

package recorder

import (
	"context"
	"errors"
	"net"
	"os"
	"os/exec"
	"os/user"
	"strconv"
	"strings"
	"time"

	"golang.org/x/sys/unix"
)

// PeerCred is the account and the process at the other end of a local socket, as the kernel knows them (SO_PEERCRED).
func PeerCred(conn *net.UnixConn) (uid, pid int, err error) {
	raw, err := conn.SyscallConn()
	if err != nil {
		return 0, 0, err
	}
	var cred *unix.Ucred
	var credErr error
	if err := raw.Control(func(fd uintptr) {
		cred, credErr = unix.GetsockoptUcred(int(fd), unix.SOL_SOCKET, unix.SO_PEERCRED)
	}); err != nil {
		return 0, 0, err
	}
	if credErr != nil {
		return 0, 0, credErr
	}
	return int(cred.Uid), int(cred.Pid), nil
}

// ParentPID names the parent of a process from /proc.
func ParentPID(pid int) (int, error) {
	raw, err := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/stat")
	if err != nil {
		return 0, err
	}
	return ParentFromStat(string(raw))
}

// ProcessAlive tells whether a process exists (a zombie counts as gone).
func ProcessAlive(pid int) bool {
	raw, err := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/stat")
	if err != nil {
		return false
	}
	stat := string(raw)
	if end := strings.LastIndexByte(stat, ')'); end >= 0 {
		if fields := strings.Fields(stat[end+1:]); len(fields) > 0 && fields[0] == "Z" {
			return false
		}
	}
	return true
}

// RunPAM is the PAM hook (pam_exec in /etc/pam.d/sshd): it tells the daemon that sshd opened or closed the session
// of a connection. It never fails the login: whatever happens, the exit status is 0, and a report that could not be
// delivered is written to the authentication log.
func RunPAM(socket string) int {
	m, ok := PAMReport(os.Getenv, os.Getppid())
	if !ok {
		return 0
	}
	err := SendPAM(func() (net.Conn, error) { return net.DialTimeout("unix", socket, time.Second) }, &m, 2*time.Second)
	if err != nil {
		warn("SSH " + m.PAM + " of " + m.Username + " from " + orLocal(m.ClientAddress) + " not reported to the session daemon: " + err.Error())
	}
	return 0
}

// ListenSocket opens the daemon's socket. Every account may connect (the wrapper runs as the logged-in user);
// the peer is identified by the kernel, not by what it says.
func ListenSocket(path string) (*net.UnixListener, error) {
	if info, err := os.Lstat(path); err == nil {
		if info.Mode()&os.ModeSocket == 0 {
			return nil, errors.New(path + " exists and is not a socket")
		}
		_ = os.Remove(path)
	}
	listener, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		return nil, err
	}
	listener.SetUnlinkOnClose(true)
	if err := os.Chmod(path, 0o666); err != nil {
		listener.Close()
		return nil, err
	}
	return listener, nil
}

// LookupUser names an account: /etc/passwd first, then getent, which also asks the directory services of the
// university (SSSD, LDAP) that a static binary cannot query itself.
func LookupUser(uid int) (string, error) {
	if u, err := user.LookupId(strconv.Itoa(uid)); err == nil && u.Username != "" {
		return u.Username, nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, "getent", "passwd", strconv.Itoa(uid)).Output()
	if err != nil {
		return "", err
	}
	name, _, _ := strings.Cut(strings.TrimSpace(string(out)), ":")
	if name == "" {
		return "", errors.New("unknown account")
	}
	return name, nil
}
