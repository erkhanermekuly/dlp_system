package recorder

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"slices"
	"sort"
	"sync"
	"time"
)

// Status is what the daemon saves for "dlp-session-recorder status" and for itself across restarts
// (the last settings received, so recording goes on while the server cannot be reached).
type Status struct {
	LastContact   string    `json:"last_contact"`
	LastError     string    `json:"last_error"`
	LastErrorAt   string    `json:"last_error_at"`
	PolicyKnown   bool      `json:"policy_known"`
	Sessions      *Sessions `json:"sessions"`
	OpenLogins    int       `json:"open_logins"`
	Recording     int       `json:"recording"`
	DroppedParts  int       `json:"dropped_parts"`  // not taken: the spool was full
	RejectedParts int       `json:"rejected_parts"` // refused by the daemon's checks or by the server (400/413/422)
	PamLogins     int       `json:"pam_logins"`     // SSH logins the PAM hook reported since the daemon started
	LastPAM       string    `json:"last_pam"`       // when the PAM hook last reported a login
	PamOpen       int       `json:"pam_open"`       // SSH connections open now, as PAM reported them
	Unrecorded    int       `json:"unrecorded"`     // logins reported to the server as gone past the recorder, since the start
	Updated       string    `json:"updated"`
}

// DaemonConfig wires the daemon to its surroundings.
type DaemonConfig struct {
	Client    *Client
	Spool     *Spool
	StatePath string
	// Lookup names the account of a socket peer. The daemon never takes the account name from the wrapper.
	Lookup func(uid int) (string, error)
	Log    func(format string, args ...any)
	Now    func() time.Time
	// Grace is how long a session waits for its wrapper to come back after the connection broke (daemon restart).
	Grace time.Duration
	// PamWait is how long a login PAM reported waits for its wrapper before it is reported as gone past the recorder.
	PamWait time.Duration
	// Parent names the parent of a process, Alive tells whether a process still exists (/proc on Linux). Without
	// Parent no wrapper is matched to a PAM login; without Alive a login without its PAM close is never ended.
	Parent func(pid int) (int, error)
	Alive  func(pid int) bool
	// InCgroup tells whether a process belongs to a cgroup (cgroup.procs under /sys/fs/cgroup). Without it a wrapper
	// is matched to its PAM login through Parent only.
	InCgroup func(cgroup string, pid int) (bool, error)
	// PAMQueue is the folder where the PAM hook leaves its reports while the daemon is not running; "" for none.
	PAMQueue string
}

// Daemon keeps the sessions of the server: what the wrappers report over the socket, what the server's settings say
// is to be recorded, and what still has to be sent.
type Daemon struct {
	cfg  DaemonConfig
	kick chan struct{}

	mu       sync.Mutex
	sessions map[string]*SessionState // by session id
	logins   map[string]*login        // by login id
	pams     map[int]*pamLogin        // SSH connections PAM reported, by the pid of their sshd process
	policy   *Sessions
	known    bool // settings were received at least once
	status   Status
}

type login struct {
	id            string
	uid           int
	username      string
	clientAddress string
	startedAt     string
	terminal      bool
	command       string
	generation    int    // sessions this login has had; the first one takes the login's own id
	current       string // the session reported and recorded now; "" for none
	refused       bool   // the server refused it under the current settings
	peer          *peer  // the wrapper's connection; nil while it is away
	pid           int    // the wrapper's process, from the socket peer
	detached      time.Time
	record        bool // what the wrapper was told last
	notice        bool
}

// peer is a wrapper's connection. Writes go through a queue and a goroutine of their own with a deadline,
// so a wrapper that does not read can never hold up the daemon.
type peer struct {
	conn net.Conn
	out  chan *Message
	once sync.Once
}

func newPeer(conn net.Conn) *peer {
	p := &peer{conn: conn, out: make(chan *Message, 256)}
	go func() {
		for m := range p.out {
			_ = conn.SetWriteDeadline(time.Now().Add(5 * time.Second))
			if WriteMessage(conn, m) != nil {
				conn.Close()
				for range p.out { // drain until closed
				}
				return
			}
		}
	}()
	return p
}

func (p *peer) send(m *Message) {
	defer func() { _ = recover() }() // sent after close: the connection is gone anyway
	select {
	case p.out <- m:
	default:
		p.conn.Close()
	}
}

func (p *peer) close() {
	p.once.Do(func() {
		close(p.out)
		p.conn.Close()
	})
}

// NewDaemon loads the spool and the saved status. Sessions that were open when the daemon stopped wait Grace for
// their wrappers to reconnect.
func NewDaemon(cfg DaemonConfig) (*Daemon, error) {
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	if cfg.Log == nil {
		cfg.Log = func(string, ...any) {}
	}
	if cfg.Grace == 0 {
		cfg.Grace = 2 * time.Minute
	}
	if cfg.PamWait == 0 {
		cfg.PamWait = 30 * time.Second
	}
	d := &Daemon{cfg: cfg, kick: make(chan struct{}, 1), sessions: map[string]*SessionState{}, logins: map[string]*login{}, pams: map[int]*pamLogin{}}
	if raw, err := os.ReadFile(cfg.StatePath); err == nil {
		if json.Unmarshal(raw, &d.status) == nil {
			d.policy, d.known = d.status.Sessions, d.status.PolicyKnown
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	states, err := cfg.Spool.Sessions()
	if err != nil {
		return nil, err
	}
	now := cfg.Now()
	for _, st := range states {
		d.sessions[st.Report.ID] = st
		if st.PamPID != 0 {
			d.restorePAM(st)
			continue
		}
		l := d.logins[st.Login]
		if l == nil && !st.Ended() && !st.Abandoned {
			l = &login{id: st.Login, uid: st.UID, username: st.Report.Username, clientAddress: st.Report.ClientAddress,
				startedAt: st.Report.StartedAt, terminal: st.Terminal, command: st.Report.Command, detached: now}
			d.logins[st.Login] = l
		}
		if l != nil {
			l.generation++
			if !st.Ended() && !st.Abandoned {
				l.current = st.Report.ID
			}
		}
	}
	return d, nil
}

func (d *Daemon) nudge() {
	select {
	case d.kick <- struct{}{}:
	default:
	}
}

func (d *Daemon) save(st *SessionState) {
	st.version++
	st.Updated = Stamp(d.cfg.Now())
	if err := d.cfg.Spool.SaveSession(st); err != nil {
		d.cfg.Log("session %s: cannot save its state: %v", st.Report.ID, err)
	}
}

// Serve talks to one wrapper, or takes one report of the PAM hook. uid and pid are the account and the process of
// the peer as the kernel reported them (SO_PEERCRED).
func (d *Daemon) Serve(conn net.Conn, uid, pid int) {
	defer conn.Close()
	_ = conn.SetReadDeadline(time.Now().Add(10 * time.Second))
	first, err := ReadMessage(conn)
	if err == nil && first.Type == MsgPAM {
		if err := d.pamEvent(uid, first); err != nil {
			d.cfg.Log("PAM report from uid %d refused: %v", uid, err)
			return
		}
		_ = conn.SetWriteDeadline(time.Now().Add(2 * time.Second))
		_ = WriteMessage(conn, &Message{Type: MsgAck})
		return
	}
	if err != nil || first.Type != MsgStart {
		return
	}
	_ = conn.SetReadDeadline(time.Time{})
	p := newPeer(conn)
	defer p.close()
	l, err := d.attach(p, uid, first)
	if err != nil {
		d.cfg.Log("login from uid %d refused: %v", uid, err)
		return
	}
	d.mu.Lock()
	l.pid = pid
	d.mu.Unlock()
	d.claim(pid)
	for {
		m, err := ReadMessage(conn)
		if err != nil {
			d.detach(l, p)
			return
		}
		switch m.Type {
		case MsgPart:
			d.takePart(l, p, m)
		case MsgEnd:
			d.end(l, m)
			return
		default:
			d.detach(l, p)
			return
		}
	}
}

func (d *Daemon) attach(p *peer, uid int, m *Message) (*login, error) {
	if !IsUUID(m.Login) {
		return nil, errors.New("login id is not a UUID")
	}
	started, err := ParseTime(m.StartedAt)
	now := d.cfg.Now()
	if err != nil || started.After(now.Add(time.Minute)) || started.Before(now.Add(-30*24*time.Hour)) {
		return nil, errors.New("started_at is missing or implausible")
	}
	username, err := d.cfg.Lookup(uid)
	if err != nil || username == "" {
		username = fmt.Sprintf("uid:%d", uid)
	}
	address := ""
	if ip := net.ParseIP(m.ClientAddress); ip != nil {
		address = ip.String()
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	l := d.logins[m.Login]
	if l == nil {
		for _, st := range d.sessions {
			if st.Login == m.Login && st.UID != uid {
				return nil, errors.New("the login belongs to another account")
			}
		}
		l = &login{id: m.Login, uid: uid, username: username, clientAddress: address, startedAt: Stamp(started), terminal: m.Terminal,
			command: limitText(m.Command, maxCommand)}
		for _, st := range d.sessions {
			if st.Login == m.Login {
				l.generation++
			}
		}
		d.logins[m.Login] = l
	} else if l.uid != uid {
		return nil, errors.New("the login belongs to another account")
	}
	if l.peer != nil && l.peer != p {
		l.peer.close()
	}
	l.peer, l.detached = p, time.Time{}
	d.decide(l, true)
	return l, nil
}

func (d *Daemon) detach(l *login, p *peer) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if l.peer == p {
		l.peer, l.detached = nil, d.cfg.Now()
	}
}

// decide starts or ends the session of a login after its arrival or a change of the settings, and tells the wrapper.
func (d *Daemon) decide(l *login, tell bool) {
	// Until settings arrive nothing new is recorded, and nothing already recorded is ended: after a restart the
	// sessions of the spool go on as they were.
	covered := l.current != ""
	if d.known {
		covered = d.policy.Covers(l.username) && !l.refused
	}
	switch {
	case covered && l.current == "":
		id := l.id
		if _, used := d.sessions[id]; used || l.generation > 0 {
			id = NewUUID()
		}
		l.generation++
		st := &SessionState{Report: SessionReport{ID: id, Username: l.username, Protocol: "ssh", ClientAddress: l.clientAddress,
			StartedAt: l.startedAt, Command: l.command, Terminal: l.terminal}, Login: l.id, UID: l.uid, Terminal: l.terminal, Dirty: true}
		d.sessions[id] = st
		d.save(st)
		l.current = id
		d.nudge()
	case !covered && l.current != "":
		if st := d.sessions[l.current]; st != nil {
			st.Report.EndedAt, st.Report.EndReason, st.Dirty = Stamp(d.cfg.Now()), "policy_off", true
			d.save(st)
			d.nudge()
		}
		l.current = ""
	}
	// Logins without a terminal are recorded too (their output, or for file transfers the command and the log of
	// file operations); the notice is for a terminal only, where it cannot get mixed into a command's output.
	record := l.current != ""
	notice := record && l.terminal && d.policy != nil && d.policy.ShowIndicator
	if l.peer != nil && (tell || record != l.record || notice != l.notice) {
		l.peer.send(&Message{Type: MsgState, Record: record, Notice: notice})
	}
	l.record, l.notice = record, notice
}

func (d *Daemon) takePart(l *login, p *peer, m *Message) {
	d.mu.Lock()
	defer d.mu.Unlock()
	defer p.send(&Message{Type: MsgAck, Piece: m.Piece})
	st := d.sessions[l.current]
	if l.current == "" || st == nil || m.Part == nil {
		return // not recorded now: the wrapper drops it
	}
	if m.Piece <= st.LastPiece {
		return // sent again after a reconnection; spooled already
	}
	started, _ := ParseTime(st.Report.StartedAt)
	part := *m.Part
	if err := ValidatePart(&part, started, d.cfg.Now()); err != nil {
		d.status.RejectedParts++
		d.cfg.Log("session %s: part from the wrapper refused: %v", st.Report.ID, err)
		return
	}
	part.SessionID, part.Seq = st.Report.ID, st.NextSeq
	body, err := part.Encode()
	if err != nil {
		return
	}
	stored, err := d.cfg.Spool.AddPart(st.Report.ID, part.Seq, body)
	if err != nil || !stored {
		d.status.DroppedParts++
		if err != nil {
			d.cfg.Log("session %s: cannot spool a part: %v", st.Report.ID, err)
		} else if d.status.DroppedParts%100 == 1 {
			d.cfg.Log("spool limit reached: %d parts not recorded so far", d.status.DroppedParts)
		}
		return
	}
	st.NextSeq++
	st.LastPiece = m.Piece
	d.save(st)
	d.nudge()
}

var endReasons = []string{"logoff", "disconnect"}

func (d *Daemon) end(l *login, m *Message) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if st := d.sessions[l.current]; l.current != "" && st != nil {
		ended, err := ParseTime(m.EndedAt)
		if err != nil {
			ended = d.cfg.Now()
		}
		reason := m.EndReason
		if !slices.Contains(endReasons, reason) {
			reason = "logoff"
		}
		st.Report.EndedAt, st.Report.EndReason, st.Dirty = Stamp(ended), reason, true
		d.save(st)
		d.nudge()
	}
	l.current = ""
	if d.logins[l.id] == l {
		delete(d.logins, l.id)
	}
}

// ApplyPolicy takes the "sessions" settings of a policy poll: recording starts or stops where they changed, and every
// open session is reported again so the server knows recording goes on.
func (d *Daemon) ApplyPolicy(s *Sessions) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if !d.known || !d.policy.Equal(s) {
		for _, l := range d.logins {
			l.refused = false
		}
		for _, p := range d.pams {
			p.skipped = false
		}
	}
	d.policy, d.known = s, true
	for _, l := range d.logins {
		d.decide(l, false)
		if st := d.sessions[l.current]; l.current != "" && st != nil && !st.Dirty {
			st.Dirty = true
			st.version++
		}
	}
	d.applyPAM()
	d.nudge()
}

// Reap gives up on sessions whose wrapper has not come back within Grace. They are not reported any more,
// so the server marks them «Запись прервана»; what was recorded is still sent.
func (d *Daemon) Reap() {
	d.mu.Lock()
	defer d.mu.Unlock()
	now := d.cfg.Now()
	for id, l := range d.logins {
		if l.peer != nil || now.Sub(l.detached) < d.cfg.Grace {
			continue
		}
		if st := d.sessions[l.current]; l.current != "" && st != nil {
			st.Abandoned = true
			d.save(st)
			d.cfg.Log("session %s of %s: the wrapper is gone without an end; no further reports", st.Report.ID, st.Report.Username)
		}
		delete(d.logins, id)
	}
	d.checkPAM(now)
}

// refuse ends the recording of a session the server will not have: everything spooled for it is deleted.
func (d *Daemon) refuse(id string) {
	st := d.sessions[id]
	if st == nil {
		return
	}
	purged, _ := d.cfg.Spool.PurgeParts(id)
	if err := d.cfg.Spool.DeleteSession(id); err != nil {
		d.cfg.Log("session %s: cannot delete: %v", id, err)
	}
	delete(d.sessions, id)
	d.cfg.Log("session %s of %s: the server refused it; recording stopped, %d unsent parts deleted", id, st.Report.Username, purged)
	for _, l := range d.logins {
		if l.current == id {
			l.current, l.refused = "", true
			d.decide(l, false)
		}
	}
	for _, p := range d.pams {
		if p.session == id {
			p.session, p.skipped = "", true
		}
	}
}

// Upload is one pass of delivery: session reports first, then parts oldest first. It returns true when more is
// waiting than one pass sends, and an error when the server cannot take anything now (network, 5xx, 401, 429).
func (d *Daemon) Upload(ctx context.Context) (bool, error) {
	if err := d.sendReports(ctx); err != nil {
		return false, err
	}
	more, err := d.sendParts(ctx)
	d.cleanup()
	return more, err
}

type dueReport struct {
	report  SessionReport
	version int
}

func (d *Daemon) sendReports(ctx context.Context) error {
	d.mu.Lock()
	due := []dueReport{}
	for _, st := range d.sessions {
		if st.Dirty {
			due = append(due, dueReport{st.Report, st.version})
		}
	}
	d.mu.Unlock()
	sort.Slice(due, func(i, j int) bool { return due[i].report.StartedAt < due[j].report.StartedAt })
	for len(due) > 0 {
		batch := due[:min(MaxReports, len(due))]
		due = due[len(batch):]
		if err := d.sendBatch(ctx, batch); err != nil {
			return err
		}
	}
	return nil
}

func (d *Daemon) sendBatch(ctx context.Context, batch []dueReport) error {
	reports := make([]SessionReport, len(batch))
	for i := range batch {
		reports[i] = batch[i].report
	}
	refused, err := d.cfg.Client.ReportSessions(ctx, reports)
	if status := StatusOf(err); status == http.StatusBadRequest || status == http.StatusConflict ||
		status == http.StatusRequestEntityTooLarge || status == http.StatusUnprocessableEntity {
		if len(batch) > 1 { // find the one the server objects to
			for i := range batch {
				if err := d.sendBatch(ctx, batch[i:i+1]); err != nil {
					return err
				}
			}
			return nil
		}
		d.mu.Lock()
		d.cfg.Log("session %s: the server will not take its report (%d); dropped", batch[0].report.ID, status)
		d.refuse(batch[0].report.ID)
		d.mu.Unlock()
		return nil
	}
	if err != nil {
		return err
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	for _, item := range batch {
		if slices.Contains(refused, item.report.ID) {
			d.refuse(item.report.ID)
			continue
		}
		if st := d.sessions[item.report.ID]; st != nil {
			st.Known = true
			if st.version == item.version {
				st.Dirty = false
			}
			d.save(st)
		}
	}
	return nil
}

// partsPerPass bounds one pass so reports of new sessions never wait behind a long backlog of parts.
const partsPerPass = 100

func (d *Daemon) sendParts(ctx context.Context) (bool, error) {
	files, err := d.cfg.Spool.Parts()
	if err != nil {
		return false, err
	}
	sent := 0
	for _, f := range files {
		d.mu.Lock()
		st := d.sessions[f.Session]
		known := st != nil && st.Known
		d.mu.Unlock()
		if st == nil {
			_ = d.cfg.Spool.RemovePart(f) // its session was refused or dropped
			continue
		}
		if !known {
			continue // the server has not accepted the session yet: a part now would be answered 409
		}
		if sent == partsPerPass {
			return true, nil
		}
		body, err := d.cfg.Spool.ReadPart(f)
		if err != nil {
			_ = d.cfg.Spool.RemovePart(f)
			continue
		}
		outcome, err := d.cfg.Client.SendPart(ctx, body)
		if err != nil {
			return false, err
		}
		sent++
		switch outcome {
		case PartStored:
			_ = d.cfg.Spool.RemovePart(f)
		case PartGone:
			d.mu.Lock()
			d.refuse(f.Session)
			d.mu.Unlock()
		case PartRejected:
			_ = d.cfg.Spool.RemovePart(f)
			d.mu.Lock()
			d.status.RejectedParts++
			d.mu.Unlock()
			d.cfg.Log("session %s: the server refused part %d as it is; dropped", f.Session, f.Seq)
		}
	}
	return false, nil
}

// cleanup forgets sessions that are over and fully delivered, and those the server could not be told about for longer
// than the spool keeps parts.
func (d *Daemon) cleanup() {
	files, err := d.cfg.Spool.Parts()
	if err != nil {
		return
	}
	waiting := map[string]bool{}
	for _, f := range files {
		waiting[f.Session] = true
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	now := d.cfg.Now()
	for id, st := range d.sessions {
		if !st.Ended() && !st.Abandoned {
			continue
		}
		updated, _ := ParseTime(st.Updated)
		if (!st.Dirty && !waiting[id]) || now.Sub(updated) > d.cfg.Spool.MaxAge {
			if err := d.cfg.Spool.DeleteSession(id); err == nil {
				delete(d.sessions, id)
			}
		}
	}
}

// Poll is one contact with the server: heartbeat and settings. It returns the poll interval the server asks for.
func (d *Daemon) Poll(ctx context.Context) (time.Duration, error) {
	seconds, err := d.cfg.Client.Heartbeat(ctx)
	if err != nil {
		return 0, err
	}
	sessions, err := d.cfg.Client.Policy(ctx)
	if err != nil {
		return 0, err
	}
	d.ApplyPolicy(sessions)
	d.mu.Lock()
	d.status.LastContact = Stamp(d.cfg.Now())
	d.status.LastError = ""
	d.mu.Unlock()
	d.SaveStatus() // the settings are kept for a restart while the server is out of reach
	if seconds < 10 || seconds > 3600 {
		seconds = 60
	}
	return time.Duration(seconds) * time.Second, nil
}

// Failed notes an error for the status.
func (d *Daemon) Failed(err error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	message := err.Error()
	if StatusOf(err) == http.StatusUnauthorized {
		message = "the server does not accept the device token (device disabled or deleted in the console?)"
	}
	d.status.LastError, d.status.LastErrorAt = message, Stamp(d.cfg.Now())
}

// SaveStatus writes the status file.
func (d *Daemon) SaveStatus() {
	d.mu.Lock()
	d.status.PolicyKnown, d.status.Sessions = d.known, d.policy
	d.status.OpenLogins, d.status.Recording, d.status.PamOpen = len(d.logins), 0, len(d.pams)
	for _, l := range d.logins {
		if l.record {
			d.status.Recording++
		}
	}
	d.status.Updated = Stamp(d.cfg.Now())
	raw, err := json.MarshalIndent(d.status, "", "  ")
	d.mu.Unlock()
	if err == nil {
		if err := WriteFileAtomic(d.cfg.StatePath, raw, 0o600); err != nil {
			d.cfg.Log("cannot save the status: %v", err)
		}
	}
}

// Run polls the server and delivers the spool until ctx ends. A failure is retried with a growing pause and never
// stops the daemon; the sessions keep being recorded into the spool meanwhile.
func (d *Daemon) Run(ctx context.Context) {
	go d.deliver(ctx)
	backoff := 5 * time.Second
	for {
		wait, err := d.Poll(ctx)
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			d.Failed(err)
			d.cfg.Log("contact with the server failed (%v); retry in %s", err, backoff)
			wait, backoff = backoff, min(backoff*2, 5*time.Minute)
		} else {
			backoff = 5 * time.Second
		}
		if err != nil {
			d.SaveStatus()
		}
		select {
		case <-ctx.Done():
			d.SaveStatus()
			return
		case <-time.After(wait):
		}
	}
}

func (d *Daemon) deliver(ctx context.Context) {
	backoff, retryAt := 5*time.Second, time.Time{}
	tick := time.NewTicker(2 * time.Second)
	defer tick.Stop()
	lastExpire := time.Time{}
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		case <-d.kick:
		}
		d.TakePAMQueue()
		d.Reap()
		if now := time.Now(); now.Sub(lastExpire) > time.Minute {
			lastExpire = now
			if n, _ := d.cfg.Spool.Expire(d.cfg.Now()); n > 0 {
				d.cfg.Log("%d parts older than %s deleted unsent", n, d.cfg.Spool.MaxAge)
			}
		}
		if time.Now().Before(retryAt) {
			continue
		}
		more, err := d.Upload(ctx)
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			d.Failed(err)
			d.SaveStatus()
			d.cfg.Log("delivery failed (%v); retry in %s", err, backoff)
			retryAt, backoff = time.Now().Add(backoff), min(backoff*2, 5*time.Minute)
			continue
		}
		backoff, retryAt = 5*time.Second, time.Time{}
		if more {
			d.nudge()
		}
	}
}
