package recorder

import (
	"errors"
	"net"
	"strconv"
	"strings"
	"time"
)

// Logins that go past the recorder.
//
// sshd starts ForceCommand through the user's own shell, and the shell may read the user's startup files first
// (~/.zshenv; ~/.bashrc with Debian's bash). A user who puts "exec bash" there never reaches the wrapper. PAM runs
// earlier and as root: pam_exec calls "dlp-session-recorder pam" when sshd opens and closes the PAM session of a
// connection, and the hook tells the daemon. Every process of that connection, the wrapper included, descends from
// the sshd process that opened the PAM session, so the daemon matches a wrapper to its connection by walking the
// wrapper's parents. A connection no wrapper joined within PamWait (or that closed before) is reported to the server
// as a login without the recorder: the login is known, its output is not.

// pamLogin is an SSH connection PAM reported.
type pamLogin struct {
	pid      int // the sshd process that opened the PAM session
	username string
	address  string
	opened   time.Time
	claimed  bool   // a wrapper of this connection reached the daemon
	session  string // the session reported for it as gone past the recorder; "" while none
	skipped  bool   // not covered by the settings when its time came: nothing to report
}

// UnrecordedNoRecorder marks the report of a login that PAM saw and the recorder did not.
const UnrecordedNoRecorder = "no_recorder"

// maxAncestors bounds the walk from a wrapper to its sshd: sshd [priv] → sshd user@pts → shell → wrapper, with
// room for a shell that forks instead of exec'ing the command.
const maxAncestors = 12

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
	switch m.PAM {
	case "open":
		if old := d.pams[m.PID]; old != nil {
			d.endPAM(old, now, "disconnect") // the pid was taken again: the old connection is over
		}
		d.pams[m.PID] = &pamLogin{pid: m.PID, username: username, address: address, opened: now}
		d.status.PamLogins++
		d.status.LastPAM = Stamp(now)
	case "close":
		p := d.pams[m.PID]
		if p == nil {
			return nil
		}
		if !p.claimed && p.session == "" && !p.skipped {
			d.unrecorded(p, now, "logoff")
		}
		d.endPAM(p, now, "logoff")
		delete(d.pams, m.PID)
	default:
		return errors.New("unknown PAM event " + strconv.Quote(m.PAM))
	}
	return nil
}

// claim marks the connection of a wrapper that has just arrived: the PAM login among its parents.
func (d *Daemon) claim(pid int) {
	if d.cfg.Parent == nil || pid <= 1 {
		return
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if len(d.pams) == 0 {
		return
	}
	for i := 0; i < maxAncestors && pid > 1; i++ {
		if p := d.pams[pid]; p != nil {
			p.claimed = true
			return
		}
		parent, err := d.cfg.Parent(pid)
		if err != nil {
			d.cfg.Log("wrapper process %d: its parents cannot be read (%v); is /proc mounted with hidepid?", pid, err)
			return
		}
		pid = parent
	}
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
	st := &SessionState{Report: SessionReport{ID: NewUUID(), Username: p.username, Protocol: "ssh", ClientAddress: p.address,
		StartedAt: Stamp(p.opened), Unrecorded: UnrecordedNoRecorder}, UID: -1, PamPID: p.pid, Dirty: true}
	if !ended.IsZero() {
		st.Report.EndedAt, st.Report.EndReason = Stamp(ended), reason
	}
	d.sessions[st.Report.ID] = st
	d.save(st)
	p.session = st.Report.ID
	d.status.Unrecorded++
	d.cfg.Log("SSH login of %s from %s (sshd %d): no recorder joined it; reported as a login without recording", p.username, orLocal(p.address), p.pid)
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
		if !p.claimed && p.session == "" && !p.skipped && (!alive || now.Sub(p.opened) >= d.cfg.PamWait) {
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
	d.pams[st.PamPID] = &pamLogin{pid: st.PamPID, username: st.Report.Username, address: st.Report.ClientAddress, opened: opened, session: st.Report.ID}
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
