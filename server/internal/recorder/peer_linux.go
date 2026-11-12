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
	"syscall"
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

// ProcessAlive tells whether a process exists. kill(pid, 0) answers EPERM for a process of another account, so it
// works where /proc hides other accounts' processes (hidepid).
func ProcessAlive(pid int) bool {
	err := unix.Kill(pid, 0)
	return err == nil || errors.Is(err, unix.EPERM)
}

// cgroupRoots are where the cgroup hierarchies are mounted: the unified one, then systemd's named one (cgroup v1).
var cgroupRoots = []string{"/sys/fs/cgroup", "/sys/fs/cgroup/unified", "/sys/fs/cgroup/systemd"}

// InCgroup tells whether a process belongs to a cgroup, from its cgroup.procs (readable by everyone, whatever /proc
// shows).
func InCgroup(cgroup string, pid int) (bool, error) {
	if !SessionScope(cgroup) {
		return false, errors.New("not a session scope")
	}
	var last error
	for _, root := range cgroupRoots {
		raw, err := os.ReadFile(root + cgroup + "/cgroup.procs")
		if err != nil {
			last = err
			continue
		}
		return ProcsListed(string(raw), pid), nil
	}
	return false, last
}

func ownedByRoot(info os.FileInfo) bool {
	st, ok := info.Sys().(*syscall.Stat_t)
	return ok && st.Uid == 0
}

// RunPAM is the PAM hook (pam_exec in /etc/pam.d/sshd): it tells the daemon that sshd opened or closed the session
// of a connection. It never fails the login: whatever happens, the exit status is 0. A report the daemon cannot take
// now is left in its queue folder for when it runs again, and written to the authentication log.
func RunPAM(o PAMOptions) int {
	m, ok := PAMReport(os.Getenv, os.Getppid())
	if !ok {
		return 0
	}
	if raw, err := os.ReadFile("/proc/self/cgroup"); err == nil {
		m.Cgroup = CgroupOf(string(raw))
	}
	if m.PAM == "open" {
		m.Reason, m.Detail = classifyLogin(o.Sshd, m.Username, m.ClientAddress, os.Getenv("SSH_CONNECTION"))
	}
	err := SendPAM(func() (net.Conn, error) { return net.DialTimeout("unix", o.Socket, time.Second) }, &m, 2*time.Second)
	if err == nil {
		return 0
	}
	what := "SSH " + m.PAM + " of " + m.Username + " from " + orLocal(m.ClientAddress)
	if o.Queue == "" {
		warn(what + " not reported to the session daemon: " + err.Error())
		return 0
	}
	uid, gid := 0, 0
	if account, lerr := user.Lookup(o.Account); lerr == nil { // without the account the daemon runs as root
		uid, _ = strconv.Atoi(account.Uid)
		gid, _ = strconv.Atoi(account.Gid)
	}
	if _, serr := os.Stat(o.Queue); errors.Is(serr, os.ErrNotExist) {
		// Normally the daemon has made the folder; made here, it is given to the daemon all the same.
		if merr := os.MkdirAll(o.Queue, 0o700); merr == nil {
			_ = os.Chown(o.Queue, uid, gid)
		}
	}
	owner := func(file string) error {
		// root keeps the file (the daemon takes only root's files); the group lets the daemon read it.
		if cerr := os.Chown(file, 0, gid); cerr != nil {
			return cerr
		}
		return os.Chmod(file, 0o640)
	}
	if qerr := QueuePAM(o.Queue, &m, time.Now(), owner); qerr != nil {
		warn(what + " not reported to the session daemon (" + err.Error() + ") and not queued: " + qerr.Error())
		return 0
	}
	warn(what + ": the session daemon is not running (" + err.Error() + "); the report is queued for it")
	return 0
}

// classifyLogin says why no wrapper is to be expected for a login, as root sees the account: no shell, or sshd gives
// it a ForceCommand of its own. "" when the wrapper should come.
func classifyLogin(sshd, username, address, connection string) (reason, detail string) {
	if shell, err := accountShell(username); err == nil && AccountShellBlocked(shell) {
		return ReasonNoShell, shell
	}
	if sshd == "" {
		return "", ""
	}
	spec := "user=" + username + ",host=" + orHost(address) + ",addr=" + orHost(address)
	if fields := strings.Fields(connection); len(fields) == 4 {
		spec += ",laddr=" + fields[2] + ",lport=" + fields[3]
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, sshd, "-T", "-C", spec).Output()
	if err != nil {
		return "", ""
	}
	if force := EffectiveForceCommand(string(out)); OwnCommand(force) {
		return ReasonOwnCommand, force
	}
	return "", ""
}

func orHost(address string) string {
	if address == "" {
		return "127.0.0.1"
	}
	return address
}

// accountShell is the shell of an account: /etc/passwd first, then getent (directory services).
func accountShell(username string) (string, error) {
	if raw, err := os.ReadFile("/etc/passwd"); err == nil {
		for _, line := range strings.Split(string(raw), "\n") {
			fields := strings.Split(line, ":")
			if len(fields) == 7 && fields[0] == username {
				return fields[6], nil
			}
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, "getent", "passwd", username).Output()
	if err != nil {
		return "", err
	}
	fields := strings.Split(strings.TrimSpace(string(out)), ":")
	if len(fields) != 7 {
		return "", errors.New("unknown account")
	}
	return fields[6], nil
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
