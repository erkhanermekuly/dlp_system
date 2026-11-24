package recorder

import (
	"encoding/json"
	"errors"
	"net"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

// Logins that go past the recorder.
//
// sshd starts ForceCommand through the user's own shell, and the shell may read the user's startup files first
// (~/.zshenv; ~/.bashrc with Debian's bash). With the recorder as the login shell (dlp-shell) that cannot happen, but
// an account may still be left with its own shell, have a ForceCommand of its own, or have no shell at all. PAM runs
// earlier and as root: pam_exec calls "dlp-session-recorder pam" when sshd opens and closes the PAM session of a
// connection, and the hook tells the daemon. Every process of that connection, the wrapper included, lies in the
// logind session scope of the sshd process that opened the PAM session (and descends from that process), so the
// daemon matches a wrapper to its connection by the scope, or by walking the wrapper's parents. A connection no
// wrapper joined within PamWait (or that closed before) is reported to the server as a login without the recorder:
// the login is known, its output is not.

// PAMOptions configure the PAM hook.
type PAMOptions struct {
	Socket  string
	Queue   string // the daemon's queue folder for reports made while it is not running
	Sshd    string // sshd, asked for the effective configuration of the account
	Account string // the daemon's account, which must be able to read queued reports
}

// pamLogin is an SSH connection PAM reported.
type pamLogin struct {
	pid      int // the sshd process that opened the PAM session
	cgroup   string
	username string
	address  string
	reason   string // "" (a wrapper is expected), ReasonOwnCommand, ReasonNoShell
	detail   string
	opened   time.Time
	due      time.Time // when a wrapper that has not come is given up
	claimed  bool      // a wrapper of this connection reached the daemon
	session  string    // the session reported for it as gone past the recorder; "" while none
	skipped  bool      // not covered by the settings when its time came: nothing to report
}

// Values of SessionReport.Unrecorded.
const (
	UnrecordedNoRecorder = "no_recorder" // a wrapper was expected and none came
	ReasonOwnCommand     = "own_command" // sshd gives the account a ForceCommand of its own (e.g. internal-sftp)
	ReasonNoShell        = "no_shell"    // the account has no shell (nologin, false)
)

// maxAncestors bounds the walk from a wrapper to its sshd: sshd [priv] → sshd user@pts → shell → wrapper, with
// room for a shell that forks instead of exec'ing the command.
const maxAncestors = 12

// maxCommand bounds the command line kept for a session.
const maxCommand = 1000

// limitText cuts a text to at most n bytes without splitting a character.
func limitText(text string, n int) string {
	text = strings.ToValidUTF8(text, "?")
	if len(text) <= n {
		return text
	}
	for n > 0 && !utf8.RuneStart(text[n]) {
		n--
	}
	return text[:n]
}

// SessionScope tells whether a cgroup is a logind session scope, the only kind that holds one connection alone.
// The service cgroup of sshd, where it would be without pam_systemd, holds every connection and proves nothing.
func SessionScope(cgroup string) bool {
	if !strings.HasPrefix(cgroup, "/") || strings.Contains(cgroup, "..") || len(cgroup) > 512 {
		return false
	}
	base := path.Base(cgroup)
	return strings.HasPrefix(base, "session-") && strings.HasSuffix(base, ".scope")
}

// pamEvent takes one report of the PAM hook. Only root may make one: anyone else could invent logins.
func (d *Daemon) pamEvent(uid int, m *Message) error {
	if uid != 0 {
		return errors.New("only root reports PAM sessions")
	}
	if m.PID <= 1 {
		return errors.New("no sshd process")
	}
	username := strings.TrimSpace(m.Username)
	if username == "" || len(username) > 200 {
		return errors.New("no account")
	}
	address := ""
	if ip := net.ParseIP(strings.TrimSpace(m.ClientAddress)); ip != nil {
		address = ip.String()
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	now := d.cfg.Now()
	at, queued := now, false
	if m.At != "" { // a report the hook kept on disk while the daemon was not running
		if moment, err := ParseTime(m.At); err == nil && moment.Before(now.Add(time.Minute)) {
			at, queued = moment, true
		}
	}
	switch m.PAM {
	case "open":
		if old := d.pams[m.PID]; old != nil {
			d.endPAM(old, at, "disconnect") // the pid was taken again: the old connection is over
		}
		p := &pamLogin{pid: m.PID, username: username, address: address, opened: at, due: at.Add(d.cfg.PamWait)}
		if SessionScope(m.Cgroup) {
			p.cgroup = m.Cgroup
		}
		if m.Reason == ReasonOwnCommand || m.Reason == ReasonNoShell {
			p.reason, p.detail = m.Reason, limitText(m.Detail, 200)
		}
		if queued {
			// The wrappers of connections opened while the daemon was away come back on their own; give them time.
			p.due = now.Add(d.cfg.PamWait)
		}
		d.pams[m.PID] = p
		if queued {
			p.claimed = d.claimedAlready(p)
		}
		d.status.PamLogins++
		d.status.LastPAM = Stamp(now)
	case "close":
		p := d.pams[m.PID]
		if p == nil {
			return nil
		}
		if !p.claimed && p.session == "" && !p.skipped {
			d.unrecorded(p, at, "logoff")
		}
		d.endPAM(p, at, "logoff")
		delete(d.pams, m.PID)
	default:
		return errors.New("unknown PAM event " + strconv.Quote(m.PAM))
	}
	return nil
}

// claim marks the connection of a wrapper that has just arrived: the PAM login whose session scope holds the
// wrapper, or else the one among its parents.
func (d *Daemon) claim(pid int) {
	if pid <= 1 {
		return
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if p := d.connectionOf(pid); p != nil {
		p.claimed = true
	}
}

// connectionOf finds the PAM login a wrapper process belongs to. Called with d.mu held.
func (d *Daemon) connectionOf(pid int) *pamLogin {
	if len(d.pams) == 0 || pid <= 1 {
		return nil
	}
	if d.cfg.InCgroup != nil {
		for _, p := range d.pams {
			if p.cgroup == "" {
				continue
			}
			if in, err := d.cfg.InCgroup(p.cgroup, pid); err == nil && in {
				return p
			}
		}
	}
	if d.cfg.Parent == nil {
		return nil
	}
	for i := 0; i < maxAncestors && pid > 1; i++ {
		if p := d.pams[pid]; p != nil {
			return p
		}
		parent, err := d.cfg.Parent(pid)
		if err != nil {
			return nil // gone, or hidden by hidepid: the scope above is the way then
		}
		pid = parent
	}
	return nil
}

// claimedAlready tells whether a wrapper already connected belongs to a PAM login that has just become known (a
// report from the queue, read after the wrappers came back). Called with d.mu held.
func (d *Daemon) claimedAlready(p *pamLogin) bool {
	for _, l := range d.logins {
		if l.pid > 1 && d.connectionOf(l.pid) == p {
			return true
		}
	}
	return false
}

// unrecorded reports a PAM login no wrapper joined, if the settings cover its account. ended is zero while the
// connection is open. Called with d.mu held.
func (d *Daemon) unrecorded(p *pamLogin, ended time.Time, reason string) {
	if !d.known {
		return // no settings yet: decided at the next check, or not at all if the connection closes first
	}
	if !d.policy.Covers(p.username) {
		p.skipped = true
		return
	}
	kind := UnrecordedNoRecorder
	if p.reason != "" {
		kind = p.reason
	}
	st := &SessionState{Report: SessionReport{ID: NewUUID(), Username: p.username, Protocol: "ssh", ClientAddress: p.address,
		StartedAt: Stamp(p.opened), Unrecorded: kind, Detail: p.detail}, UID: -1, PamPID: p.pid, Dirty: true}
	if !ended.IsZero() {
		st.Report.EndedAt, st.Report.EndReason = Stamp(ended), reason
	}
	d.sessions[st.Report.ID] = st
	d.save(st)
	p.session = st.Report.ID
	if kind == UnrecordedNoRecorder {
		d.status.Unrecorded++
		d.cfg.Log("SSH login of %s from %s (sshd %d): no recorder joined it; reported as a login without recording", p.username, orLocal(p.address), p.pid)
	}
	d.nudge()
}

// endPAM ends the session reported for a PAM login, if there is one and it is open. Called with d.mu held.
func (d *Daemon) endPAM(p *pamLogin, now time.Time, reason string) {
	if st := d.sessions[p.session]; p.session != "" && st != nil && !st.Ended() {
		st.Report.EndedAt, st.Report.EndReason, st.Dirty = Stamp(now), reason, true
		d.save(st)
		d.nudge()
	}
}

// checkPAM reports the PAM logins whose wrapper is late, and ends those whose sshd is gone without a PAM close
// (killed, or the close was lost while the daemon was down). Called with d.mu held.
func (d *Daemon) checkPAM(now time.Time) {
	for pid, p := range d.pams {
		alive := d.cfg.Alive == nil || d.cfg.Alive(pid)
		if !p.claimed && p.session == "" && !p.skipped && (!alive || !now.Before(p.due)) {
			ended := time.Time{}
			if !alive {
				ended = now
			}
			d.unrecorded(p, ended, "disconnect")
		}
		if !alive {
			d.endPAM(p, now, "disconnect")
			delete(d.pams, pid)
		}
	}
}

// applyPAM follows new settings: a reported login no longer covered ends, the others are reported again so the
// server knows the connection is still open. Called with d.mu held.
func (d *Daemon) applyPAM() {
	for _, p := range d.pams {
		st := d.sessions[p.session]
		if p.session == "" || st == nil || st.Ended() {
			continue
		}
		if !d.policy.Covers(p.username) {
			st.Report.EndedAt, st.Report.EndReason = Stamp(d.cfg.Now()), "policy_off"
		}
		st.Dirty = true
		st.version++
		d.save(st)
	}
}

// restorePAM takes back, after a restart, a login without the recorder that was still open.
func (d *Daemon) restorePAM(st *SessionState) {
	if st.Ended() || st.Abandoned {
		return
	}
	opened, err := ParseTime(st.Report.StartedAt)
	if err != nil {
		opened = d.cfg.Now()
	}
	d.pams[st.PamPID] = &pamLogin{pid: st.PamPID, username: st.Report.Username, address: st.Report.ClientAddress, opened: opened,
		due: opened, session: st.Report.ID, reason: st.Report.Unrecorded, detail: st.Report.Detail}
}

// TakePAMQueue reads the reports the hook left on disk while the daemon was not running, oldest first, and deletes
// them. Only files of root are taken: the folder is the daemon's, but nothing else may write reports into it.
func (d *Daemon) TakePAMQueue() int {
	if d.cfg.PAMQueue == "" {
		return 0
	}
	entries, err := os.ReadDir(d.cfg.PAMQueue)
	if err != nil {
		return 0
	}
	names := []string{}
	for _, e := range entries {
		if strings.HasSuffix(e.Name(), ".json") && !e.IsDir() {
			names = append(names, e.Name())
		}
	}
	sort.Strings(names) // the names begin with the time
	taken := 0
	for _, name := range names {
		file := filepath.Join(d.cfg.PAMQueue, name)
		info, err := os.Lstat(file)
		if err != nil || !info.Mode().IsRegular() || info.Size() > 64<<10 || !ownedByRoot(info) {
			_ = os.Remove(file)
			continue
		}
		raw, err := os.ReadFile(file)
		_ = os.Remove(file)
		if err != nil {
			continue
		}
		var m Message
		if json.Unmarshal(raw, &m) != nil || m.Type != MsgPAM {
			continue
		}
		if err := d.pamEvent(0, &m); err != nil {
			d.cfg.Log("queued PAM report %s refused: %v", name, err)
			continue
		}
		taken++
	}
	if taken > 0 {
		d.cfg.Log("%d PAM reports taken from the queue of the time the daemon was not running", taken)
	}
	return taken
}

// QueuePAM leaves a report of the hook on disk for the daemon, which reads it when it runs again.
func QueuePAM(dir string, m *Message, now time.Time, owner func(path string) error) error {
	m.At = Stamp(now)
	raw, err := json.Marshal(m)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	name := now.UTC().Format("20060102T150405.000000000") + "-" + strconv.Itoa(m.PID) + "-" + m.PAM + ".json"
	file := filepath.Join(dir, name)
	if err := WriteFileAtomic(file, raw, 0o600); err != nil {
		return err
	}
	if owner != nil {
		return owner(file)
	}
	return nil
}

func orLocal(address string) string {
	if address == "" {
		return "the local host"
	}
	return address
}

// PAMReport is what the hook has to say, from pam_exec's environment: PAM_TYPE, PAM_SERVICE, PAM_USER, PAM_RHOST.
// ok is false for what the hook leaves alone: other PAM stages and services other than sshd.
func PAMReport(getenv func(string) string, sshd int) (m Message, ok bool) {
	kind := map[string]string{"open_session": "open", "close_session": "close"}[getenv("PAM_TYPE")]
	if kind == "" || getenv("PAM_SERVICE") != "sshd" {
		return Message{}, false
	}
	return Message{Type: MsgPAM, PAM: kind, Service: "sshd", Username: getenv("PAM_USER"), ClientAddress: getenv("PAM_RHOST"), PID: sshd}, true
}

// SendPAM delivers one report of the hook and waits for the daemon to take it, all within timeout.
func SendPAM(dial func() (net.Conn, error), m *Message, timeout time.Duration) error {
	conn, err := dial()
	if err != nil {
		return err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(timeout))
	if err := WriteMessage(conn, m); err != nil {
		return err
	}
	answer, err := ReadMessage(conn)
	if err != nil {
		return err
	}
	if answer.Type != MsgAck {
		return errors.New("unexpected answer " + answer.Type)
	}
	return nil
}

// ParentFromStat reads the parent pid from the text of /proc/<pid>/stat: "pid (comm) state ppid ...", where comm
// may itself hold spaces and parentheses.
func ParentFromStat(stat string) (int, error) {
	end := strings.LastIndexByte(stat, ')')
	if end < 0 {
		return 0, errors.New("malformed stat")
	}
	fields := strings.Fields(stat[end+1:])
	if len(fields) < 2 {
		return 0, errors.New("malformed stat")
	}
	return strconv.Atoi(fields[1])
}

// CgroupOf reads the cgroup of a process from the text of /proc/<pid>/cgroup: the unified hierarchy ("0::/...") or,
// with the old hierarchies, the one of systemd ("1:name=systemd:/...").
func CgroupOf(text string) string {
	legacy := ""
	for _, line := range strings.Split(text, "\n") {
		parts := strings.SplitN(strings.TrimSpace(line), ":", 3)
		if len(parts) != 3 {
			continue
		}
		if parts[0] == "0" && parts[1] == "" {
			return parts[2]
		}
		if parts[1] == "name=systemd" {
			legacy = parts[2]
		}
	}
	return legacy
}

// ProcsListed tells whether a pid is in the text of a cgroup.procs file.
func ProcsListed(text string, pid int) bool {
	want := strconv.Itoa(pid)
	for _, line := range strings.Split(text, "\n") {
		if strings.TrimSpace(line) == want {
			return true
		}
	}
	return false
}

// AccountShellBlocked tells whether a shell keeps an account from logging in.
func AccountShellBlocked(shell string) bool {
	switch path.Base(strings.TrimSpace(shell)) {
	case "nologin", "false":
		return true
	}
	return strings.TrimSpace(shell) == ""
}

// EffectiveForceCommand reads the forcecommand line from the output of "sshd -T"; "" when there is none.
func EffectiveForceCommand(config string) string {
	for _, line := range strings.Split(config, "\n") {
		if value, ok := strings.CutPrefix(strings.TrimSpace(line), "forcecommand "); ok {
			value = strings.TrimSpace(value)
			if value == "none" {
				return ""
			}
			return value
		}
	}
	return ""
}

// OwnCommand tells whether a ForceCommand is something else than the recorder's wrapper.
func OwnCommand(force string) bool {
	if force == "" {
		return false
	}
	words := strings.Fields(force)
	return !(path.Base(words[0]) == "dlp-session-recorder" && len(words) > 1 && words[1] == "shell")
}
