package recorder

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

// harness is a daemon on a spool in a temporary directory, talking to the stub server, with wrappers connected
// over in-memory pipes. uid 1000 is "a.ivanov"; uid 1001 is "b.petrov".
type harness struct {
	t     *testing.T
	stub  *stub
	dir   string
	spool *Spool
	mu    sync.Mutex
	d     *Daemon
	down  bool
	logs  []string
	// The processes of the machine as /proc would show them: parent of each pid, and those that are gone.
	parents map[int]int
	dead    map[int]bool
	cgroups map[string][]int // members of each cgroup, as cgroup.procs would list them
	noProc  bool             // /proc hides other accounts' processes (hidepid)
}

var accounts = map[int]string{1000: "a.ivanov", 1001: "b.petrov", 0: "root"}

func newHarness(t *testing.T) *harness {
	h := &harness{t: t, stub: newStub(t), dir: t.TempDir(), parents: map[int]int{}, dead: map[int]bool{}, cgroups: map[string][]int{}}
	h.restart()
	return h
}

// restart replaces the daemon with a new one on the same spool, as a service restart would.
func (h *harness) restart() {
	spool, err := OpenSpool(filepath.Join(h.dir, "spool"))
	if err != nil {
		h.t.Fatal(err)
	}
	d, err := NewDaemon(DaemonConfig{Client: h.stub.client(h.t), Spool: spool, StatePath: filepath.Join(h.dir, "status.json"),
		Lookup: func(uid int) (string, error) {
			if name, ok := accounts[uid]; ok {
				return name, nil
			}
			return "", errors.New("unknown")
		},
		Log: func(format string, args ...any) {
			h.mu.Lock()
			h.logs = append(h.logs, fmt.Sprintf(format, args...))
			h.mu.Unlock()
		},
		Grace:    200 * time.Millisecond,
		PamWait:  150 * time.Millisecond,
		PAMQueue: filepath.Join(h.dir, "pam-queue"),
		InCgroup: func(cgroup string, pid int) (bool, error) {
			h.mu.Lock()
			defer h.mu.Unlock()
			members, ok := h.cgroups[cgroup]
			if !ok {
				return false, errors.New("no such cgroup")
			}
			return slices.Contains(members, pid), nil
		},
		Parent: func(pid int) (int, error) {
			h.mu.Lock()
			defer h.mu.Unlock()
			if h.noProc {
				return 0, errors.New("hidden")
			}
			if parent, ok := h.parents[pid]; ok {
				return parent, nil
			}
			return 1, nil
		},
		Alive: func(pid int) bool {
			h.mu.Lock()
			defer h.mu.Unlock()
			return !h.dead[pid]
		},
	})
	if err != nil {
		h.t.Fatal(err)
	}
	h.mu.Lock()
	h.d, h.spool = d, spool
	h.mu.Unlock()
}

func (h *harness) daemon() *Daemon {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.d
}

func (h *harness) dialAs(uid int) func() (net.Conn, error) { return h.dialFrom(uid, 0) }

// dialFrom connects as the process pid of the account uid.
func (h *harness) dialFrom(uid, pid int) func() (net.Conn, error) {
	return func() (net.Conn, error) {
		h.mu.Lock()
		d, down := h.d, h.down
		h.mu.Unlock()
		if down {
			return nil, errors.New("connection refused")
		}
		wrapper, daemon := net.Pipe()
		go d.Serve(daemon, uid, pid)
		return wrapper, nil
	}
}

// wrapper is the shell wrapper's side of one login, without a pty: what the relay would feed it.
type wrapper struct {
	link    *Link
	builder *Builder
	mu      sync.Mutex
	states  []bool
}

func (h *harness) login(uid int, claimed string, terminal bool) *wrapper {
	return h.loginFrom(uid, 0, claimed, terminal)
}

// loginFrom is a login whose wrapper is the process pid.
func (h *harness) loginFrom(uid, pid int, claimed string, terminal bool) *wrapper {
	w := &wrapper{builder: NewBuilder(120, 40)}
	start := Message{Login: NewUUID(), Username: claimed, ClientAddress: "10.10.4.27", StartedAt: Stamp(time.Now()), Terminal: terminal}
	w.link = NewLink(h.dialFrom(uid, pid), start, func(record, notice bool) {
		w.mu.Lock()
		w.states = append(w.states, record)
		w.mu.Unlock()
	})
	w.link.retry = 20 * time.Millisecond
	if err := w.link.Connect(); err != nil {
		h.t.Fatal(err)
	}
	return w
}

// output records text as the relay would, closing a part right away.
func (w *wrapper) output(text string) {
	if !w.link.Recording() {
		return
	}
	w.builder.Output(time.Now(), []byte(text))
	w.builder.Flush(time.Now())
	for _, p := range w.builder.Take() {
		w.link.Send(p)
	}
}

func (w *wrapper) acked() bool {
	w.link.mu.Lock()
	defer w.link.mu.Unlock()
	return len(w.link.queue) == 0
}

func eventually(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting: %s", what)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func (h *harness) poll() {
	h.t.Helper()
	if _, err := h.daemon().Poll(context.Background()); err != nil {
		h.t.Fatal(err)
	}
}

func (h *harness) upload() error {
	for {
		more, err := h.daemon().Upload(context.Background())
		if err != nil || !more {
			return err
		}
	}
}

func (h *harness) spoolCount() (parts, sessions int) {
	_, parts, sessions, _, err := SpoolUsage(filepath.Join(h.dir, "spool"))
	if err != nil {
		h.t.Fatal(err)
	}
	return parts, sessions
}

func TestLoginIsReportedAtOnceRecordedAndDelivered(t *testing.T) {
	h := newHarness(t)
	h.poll()
	w := h.login(1000, "mallory", true) // the wrapper's word for the account is not taken
	if !w.link.Recording() {
		t.Fatal("a covered login with a terminal is not recorded")
	}
	// The start is reported before any output.
	if err := h.upload(); err != nil {
		t.Fatal(err)
	}
	reports, _, _ := h.stub.snapshot()
	if len(reports) != 1 || reports[0].Username != "a.ivanov" || reports[0].Protocol != "ssh" ||
		reports[0].ClientAddress != "10.10.4.27" || reports[0].EndedAt != "" || reports[0].ID != w.link.start.Login {
		t.Fatalf("start report %+v", reports)
	}
	for _, text := range []string{"Last login: today\r\n", "a.ivanov@srv-db1:~$ ", "ls\r\n", "Привет\r\n"} {
		w.output(text)
	}
	eventually(t, "parts confirmed by the daemon", w.acked)
	if !w.link.End(time.Now(), "logoff", time.Second) {
		t.Fatal("the end did not reach the daemon")
	}
	eventually(t, "end taken", func() bool {
		d := h.daemon()
		d.mu.Lock()
		defer d.mu.Unlock()
		return len(d.logins) == 0
	})
	if err := h.upload(); err != nil {
		t.Fatal(err)
	}
	reports, parts, _ := h.stub.snapshot()
	id := w.link.start.Login
	last := reports[len(reports)-1]
	if last.EndedAt == "" || last.EndReason != "logoff" {
		t.Fatalf("end report %+v", last)
	}
	got := parts[id]
	if len(got) != 4 {
		t.Fatalf("%d parts on the server", len(got))
	}
	for i, p := range got {
		if p.Seq != i || p.SessionID != id {
			t.Fatalf("part %d: seq %d session %s", i, p.Seq, p.SessionID)
		}
	}
	if joined(got) != "Last login: today\r\na.ivanov@srv-db1:~$ ls\r\nПривет\r\n" {
		t.Fatalf("%q", joined(got))
	}
	if p, s := h.spoolCount(); p != 0 || s != 0 {
		t.Fatalf("spool keeps %d parts and %d sessions after delivery", p, s)
	}
}

func TestPartsWaitUntilTheServerKnowsTheSession(t *testing.T) {
	h := newHarness(t)
	h.poll()
	h.stub.set(func(s *stub) { s.reportCode = []int{500, 503} })
	w := h.login(1000, "a.ivanov", true)
	w.output("uptime\r\n")
	eventually(t, "part spooled", w.acked)
	for i := 0; i < 2; i++ {
		if err := h.upload(); StatusOf(err) < 500 {
			t.Fatalf("pass %d: %v", i, err)
		}
	}
	_, parts, requests := h.stub.snapshot()
	for _, r := range requests {
		if strings.HasSuffix(r, "/session-terminal") {
			t.Fatal("a part was sent before the server accepted its session")
		}
	}
	if p, _ := h.spoolCount(); p != 1 || len(parts) != 0 {
		t.Fatal("the part did not stay in the spool")
	}
	if err := h.upload(); err != nil {
		t.Fatal(err)
	}
	if _, parts, _ = h.stub.snapshot(); len(parts[w.link.start.Login]) != 1 {
		t.Fatal("the part was not sent once the session was accepted")
	}
}

func TestRefusedSessionStopsAndPurges(t *testing.T) {
	h := newHarness(t)
	h.poll()
	w := h.login(1000, "a.ivanov", true)
	w.output("one\r\n")
	w.output("two\r\n")
	eventually(t, "parts spooled", w.acked)
	h.stub.set(func(s *stub) { s.refuse[w.link.start.Login] = true })
	if err := h.upload(); err != nil {
		t.Fatal(err)
	}
	eventually(t, "the wrapper is told to stop", func() bool { return !w.link.Recording() })
	_, parts, _ := h.stub.snapshot()
	if p, s := h.spoolCount(); p != 0 || s != 0 || len(parts) != 0 {
		t.Fatalf("after refusal: %d parts, %d sessions spooled, %d sent", p, s, len(parts))
	}
	// Under the same settings the login is not taken up again at the next poll.
	h.poll()
	if w.link.Recording() {
		t.Fatal("a refused login is recorded again under unchanged settings")
	}
}

func TestConflictOnAPartStopsAndPurges(t *testing.T) {
	h := newHarness(t)
	h.poll()
	w := h.login(1000, "a.ivanov", true)
	for i := 0; i < 3; i++ {
		w.output(fmt.Sprintf("line %d\r\n", i))
	}
	eventually(t, "parts spooled", w.acked)
	h.stub.set(func(s *stub) { s.partCode = func(Part) int { return 409 } })
	if err := h.upload(); err != nil {
		t.Fatal(err)
	}
	eventually(t, "the wrapper is told to stop", func() bool { return !w.link.Recording() })
	if p, s := h.spoolCount(); p != 0 || s != 0 {
		t.Fatalf("after 409: %d parts, %d sessions spooled", p, s)
	}
	_, _, requests := h.stub.snapshot()
	n := 0
	for _, r := range requests {
		if strings.HasSuffix(r, "/session-terminal") {
			n++
		}
	}
	if n != 1 {
		t.Fatalf("%d parts sent after the first 409", n-1)
	}
}

func TestRejectedPartIsDroppedAndTheRestGoesOn(t *testing.T) {
	h := newHarness(t)
	h.poll()
	w := h.login(1000, "a.ivanov", true)
	for i := 0; i < 4; i++ {
		w.output(fmt.Sprintf("line %d\r\n", i))
	}
	eventually(t, "parts spooled", w.acked)
	h.stub.set(func(s *stub) {
		s.partCode = func(p Part) int {
			switch p.Seq {
			case 1:
				return 422
			case 2:
				return 413
			}
			return 0
		}
	})
	if err := h.upload(); err != nil {
		t.Fatal(err)
	}
	_, parts, _ := h.stub.snapshot()
	got := parts[w.link.start.Login]
	if len(got) != 2 || got[0].Seq != 0 || got[1].Seq != 3 {
		t.Fatalf("stored %+v", got)
	}
	if p, _ := h.spoolCount(); p != 0 {
		t.Fatal("refused parts stayed in the spool and block the rest")
	}
	h.daemon().SaveStatus()
	st, _ := ReadStatus(filepath.Join(h.dir, "status.json"))
	if st.RejectedParts != 2 {
		t.Fatalf("rejected %d", st.RejectedParts)
	}
}

func TestServerErrorKeepsThePartForTheNextPass(t *testing.T) {
	h := newHarness(t)
	h.poll()
	w := h.login(1000, "a.ivanov", true)
	w.output("a\r\n")
	w.output("b\r\n")
	eventually(t, "parts spooled", w.acked)
	failures := 2
	h.stub.set(func(s *stub) {
		s.partCode = func(p Part) int {
			if p.Seq == 0 && failures > 0 {
				failures--
				return 500
			}
			return 0
		}
	})
	for i := 0; i < 2; i++ {
		if err := h.upload(); StatusOf(err) != 500 {
			t.Fatalf("pass %d: %v", i, err)
		}
		if _, parts, _ := h.stub.snapshot(); len(parts) != 0 {
			t.Fatal("a later part overtook the one that failed")
		}
	}
	if err := h.upload(); err != nil {
		t.Fatal(err)
	}
	_, parts, _ := h.stub.snapshot()
	if got := parts[w.link.start.Login]; len(got) != 2 || got[0].Seq != 0 {
		t.Fatalf("%+v", got)
	}
}

func TestDuplicateAnswerCountsAsDelivered(t *testing.T) {
	h := newHarness(t)
	h.poll()
	w := h.login(1000, "a.ivanov", true)
	w.output("a\r\n")
	eventually(t, "part spooled", w.acked)
	if err := h.upload(); err != nil {
		t.Fatal(err)
	}
	// The answer was lost: the same part is spooled again and the server says duplicate.
	_, parts, _ := h.stub.snapshot()
	body, _ := parts[w.link.start.Login][0].Encode()
	if ok, err := h.spool.AddPart(w.link.start.Login, 0, body); !ok || err != nil {
		t.Fatal(ok, err)
	}
	if err := h.upload(); err != nil {
		t.Fatal(err)
	}
	if p, _ := h.spoolCount(); p != 0 {
		t.Fatal("a duplicate stayed in the spool")
	}
}

func TestPolicyOffEndsTheSessionAndPolicyOnStartsAnother(t *testing.T) {
	h := newHarness(t)
	h.poll()
	w := h.login(1000, "a.ivanov", true)
	w.output("before\r\n")
	eventually(t, "part spooled", w.acked)
	h.stub.set(func(s *stub) { s.sessions = "null" })
	h.poll()
	eventually(t, "recording stops", func() bool { return !w.link.Recording() })
	w.output("while off\r\n") // not recorded
	if err := h.upload(); err != nil {
		t.Fatal(err)
	}
	reports, _, _ := h.stub.snapshot()
	first := reports[len(reports)-1]
	if first.ID != w.link.start.Login || first.EndReason != "policy_off" || first.EndedAt == "" {
		t.Fatalf("policy_off report %+v", first)
	}
	h.stub.set(func(s *stub) {
		s.sessions = `{"scope":"all","accounts":[],"interval_seconds":5,"show_indicator":false}`
	})
	h.poll()
	eventually(t, "recording resumes", w.link.Recording)
	w.output("after\r\n")
	eventually(t, "part spooled", w.acked)
	if err := h.upload(); err != nil {
		t.Fatal(err)
	}
	reports, parts, _ := h.stub.snapshot()
	second := reports[len(reports)-1]
	if second.ID == first.ID || second.EndedAt != "" || second.StartedAt != first.StartedAt {
		t.Fatalf("second session %+v", second)
	}
	if joined(parts[first.ID]) != "before\r\n" || joined(parts[second.ID]) != "after\r\n" || parts[second.ID][0].Seq != 0 {
		t.Fatalf("parts %+v", parts)
	}
}

func TestOpenSessionsAreReportedAtEveryPoll(t *testing.T) {
	h := newHarness(t)
	h.poll()
	h.login(1000, "a.ivanov", true)
	for i := 0; i < 3; i++ {
		if err := h.upload(); err != nil {
			t.Fatal(err)
		}
		h.poll()
	}
	if err := h.upload(); err != nil {
		t.Fatal(err)
	}
	reports, _, _ := h.stub.snapshot()
	if len(reports) != 4 {
		t.Fatalf("%d reports of an open session after 3 polls, want 4", len(reports))
	}
}

func TestAccountOutsideThePrivilegedListIsNeitherRecordedNorReported(t *testing.T) {
	h := newHarness(t)
	h.stub.set(func(s *stub) {
		s.sessions = `{"scope":"privileged","accounts":["b.petrov"],"interval_seconds":5,"show_indicator":true}`
	})
	h.poll()
	w := h.login(1000, "b.petrov", true) // claims to be in the list; the socket says uid 1000
	other := h.login(1001, "", true)
	if w.link.Recording() || !other.link.Recording() {
		t.Fatal("scope decided on the claimed name instead of the peer's account")
	}
	if err := h.upload(); err != nil {
		t.Fatal(err)
	}
	reports, _, _ := h.stub.snapshot()
	if len(reports) != 1 || reports[0].Username != "b.petrov" {
		t.Fatalf("%+v", reports)
	}
}

func TestLoginWithoutTerminalIsRecordedWithoutNotice(t *testing.T) {
	h := newHarness(t)
	h.poll()
	w := h.login(1000, "a.ivanov", false)
	if !w.link.Recording() {
		t.Fatal("the output of a login without a terminal (ssh -T, ssh host command) is not recorded")
	}
	if w.link.notice {
		t.Fatal("the notice would be mixed into a command's output")
	}
	if err := h.upload(); err != nil { // reported at once, like every login
		t.Fatal(err)
	}
	w.link.Send(Part{StartedAt: Stamp(time.Now()), Width: 120, Height: 40, Events: []Event{{0, "o", "$ uptime\r\n"}}})
	eventually(t, "part confirmed", w.acked)
	w.link.End(time.Now(), "logoff", time.Second)
	eventually(t, "end taken", func() bool { d := h.daemon(); d.mu.Lock(); defer d.mu.Unlock(); return len(d.logins) == 0 })
	if err := h.upload(); err != nil {
		t.Fatal(err)
	}
	reports, parts, _ := h.stub.snapshot()
	if len(parts) != 1 || len(reports) != 2 || reports[1].EndReason != "logoff" || reports[0].Terminal {
		t.Fatalf("reports %+v parts %d", reports, len(parts))
	}
}

func TestLoginBeforeTheFirstSettingsIsRecordedFromThePoll(t *testing.T) {
	h := newHarness(t)
	w := h.login(1000, "a.ivanov", true)
	if w.link.Recording() {
		t.Fatal("recorded without settings")
	}
	w.output("unseen\r\n")
	h.poll()
	eventually(t, "recording starts at the poll", w.link.Recording)
	w.output("seen\r\n")
	eventually(t, "part spooled", w.acked)
	if err := h.upload(); err != nil {
		t.Fatal(err)
	}
	_, parts, _ := h.stub.snapshot()
	if joined(parts[w.link.start.Login]) != "seen\r\n" {
		t.Fatalf("%+v", parts)
	}
	// The settings survive a restart of the daemon: a login after it is recorded before any contact with the server.
	h.restart()
	if !h.login(1001, "", true).link.Recording() {
		t.Fatal("saved settings were not used after a restart")
	}
}

func TestSpoolLimitRefusesNewPartsWithoutGapsInSeq(t *testing.T) {
	h := newHarness(t)
	h.poll()
	h.spool.MaxBytes = 600
	w := h.login(1000, "a.ivanov", true)
	for i := 0; i < 6; i++ {
		w.output(strings.Repeat("x", 100) + "\r\n")
	}
	eventually(t, "parts handled", w.acked)
	stored, _ := h.spoolCount()
	if stored == 0 || stored >= 6 {
		t.Fatalf("%d parts stored under a 600-byte limit", stored)
	}
	if err := h.upload(); err != nil {
		t.Fatal(err)
	}
	_, parts, _ := h.stub.snapshot()
	for i, p := range parts[w.link.start.Login] {
		if p.Seq != i {
			t.Fatalf("gap in seq: %d at %d", p.Seq, i)
		}
	}
	h.daemon().SaveStatus()
	if st, _ := ReadStatus(filepath.Join(h.dir, "status.json")); st.DroppedParts != 6-stored {
		t.Fatalf("dropped %d, want %d", st.DroppedParts, 6-stored)
	}
}

func TestSpoolExpiresOldParts(t *testing.T) {
	dir := t.TempDir()
	s, err := OpenSpool(dir)
	if err != nil {
		t.Fatal(err)
	}
	id := NewUUID()
	for seq := 0; seq < 3; seq++ {
		if ok, err := s.AddPart(id, seq, []byte(`{}`)); !ok || err != nil {
			t.Fatal(ok, err)
		}
	}
	if n, _ := s.Expire(time.Now().Add(6 * 24 * time.Hour)); n != 0 {
		t.Fatal("parts younger than seven days expired")
	}
	if n, _ := s.Expire(time.Now().Add(8 * 24 * time.Hour)); n != 3 {
		t.Fatalf("%d expired", n)
	}
	if bytes, parts := s.Usage(); bytes != 0 || parts != 0 {
		t.Fatal(bytes, parts)
	}
	reopened, _ := OpenSpool(dir)
	if _, parts := reopened.Usage(); parts != 0 {
		t.Fatal(parts)
	}
	if _, err := s.AddPart("../../etc/passwd", 0, nil); err == nil {
		t.Fatal("a session id that is not a UUID made a file name")
	}
}

func TestDaemonRestartResumesTheSameSession(t *testing.T) {
	h := newHarness(t)
	h.poll()
	w := h.login(1000, "a.ivanov", true)
	w.output("before restart\r\n")
	eventually(t, "part spooled", w.acked)

	// The service stops: the wrapper loses its connection and keeps its parts meanwhile.
	h.mu.Lock()
	h.down = true
	old := h.d
	h.mu.Unlock()
	old.mu.Lock()
	for _, l := range old.logins {
		if l.peer != nil {
			l.peer.close()
		}
	}
	old.mu.Unlock()
	eventually(t, "the wrapper notices", func() bool { return !w.link.Connected() })
	w.output("during restart\r\n") // recording was on: kept by the wrapper
	h.restart()
	h.mu.Lock()
	h.down = false
	h.mu.Unlock()
	eventually(t, "the wrapper reconnects", w.link.Connected)
	eventually(t, "parts confirmed", w.acked)
	w.output("after restart\r\n")
	eventually(t, "parts confirmed", w.acked)
	if err := h.upload(); err != nil {
		t.Fatal(err)
	}
	reports, parts, _ := h.stub.snapshot()
	for _, r := range reports {
		if r.ID != w.link.start.Login || r.EndedAt != "" {
			t.Fatalf("restart changed the session: %+v", r)
		}
	}
	got := parts[w.link.start.Login]
	if joined(got) != "before restart\r\nduring restart\r\nafter restart\r\n" {
		t.Fatalf("%q", joined(got))
	}
	for i, p := range got {
		if p.Seq != i {
			t.Fatalf("seq %d at %d", p.Seq, i)
		}
	}
}

func TestWrapperThatVanishesIsNoLongerReported(t *testing.T) {
	h := newHarness(t)
	h.poll()
	w := h.login(1000, "a.ivanov", true)
	w.output("x\r\n")
	eventually(t, "part spooled", w.acked)
	w.link.Close() // gone without an end
	eventually(t, "detached", func() bool {
		d := h.daemon()
		d.mu.Lock()
		defer d.mu.Unlock()
		for _, l := range d.logins {
			return l.peer == nil
		}
		return false
	})
	time.Sleep(250 * time.Millisecond)
	h.daemon().Reap()
	if err := h.upload(); err != nil {
		t.Fatal(err)
	}
	before, parts, _ := h.stub.snapshot()
	h.poll()
	if err := h.upload(); err != nil {
		t.Fatal(err)
	}
	after, _, _ := h.stub.snapshot()
	if len(after) != len(before) {
		t.Fatal("an abandoned session is still reported")
	}
	for _, r := range after {
		if r.EndedAt != "" {
			t.Fatal("an abandoned session was given an end; the server is to mark it interrupted")
		}
	}
	if joined(parts[w.link.start.Login]) != "x\r\n" {
		t.Fatal("what was recorded was not delivered")
	}
	if p, s := h.spoolCount(); p != 0 || s != 0 {
		t.Fatalf("%d parts, %d sessions left", p, s)
	}
}

func TestAnotherAccountCannotContinueALogin(t *testing.T) {
	h := newHarness(t)
	h.poll()
	w := h.login(1000, "a.ivanov", true)
	thief := NewLink(h.dialAs(1001), w.link.start, nil)
	if err := thief.Connect(); err == nil {
		t.Fatal("uid 1001 took over the login of uid 1000")
	}
	if !w.link.Connected() || !w.link.Recording() {
		t.Fatal("the attempt disturbed the real login")
	}
}

func TestDaemonRefusesKeyboardInputFromTheSocket(t *testing.T) {
	h := newHarness(t)
	h.poll()
	conn, err := h.dialAs(1000)()
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	login := NewUUID()
	if err := WriteMessage(conn, &Message{Type: MsgStart, Login: login, StartedAt: Stamp(time.Now()), Terminal: true}); err != nil {
		t.Fatal(err)
	}
	if m, err := ReadMessage(conn); err != nil || !m.Record {
		t.Fatal(m, err)
	}
	part := &Part{StartedAt: Stamp(time.Now()), Width: 80, Height: 24, Events: []Event{{0, "o", "$ "}, {0.5, "i", "secret\r"}}}
	if err := WriteMessage(conn, &Message{Type: MsgPart, Piece: 1, Part: part}); err != nil {
		t.Fatal(err)
	}
	if m, err := ReadMessage(conn); err != nil || m.Type != MsgAck {
		t.Fatal(m, err)
	}
	if p, _ := h.spoolCount(); p != 0 {
		t.Fatal("a part with keyboard input was spooled")
	}
	files, _ := h.spool.Parts()
	for _, f := range files {
		body, _ := h.spool.ReadPart(f)
		if strings.Contains(string(body), `"i"`) {
			t.Fatal("keyboard input in the spool")
		}
	}
}

func TestLinkQueueIsBounded(t *testing.T) {
	l := NewLink(func() (net.Conn, error) { return nil, errors.New("down") }, Message{Login: NewUUID()}, nil)
	chunk := strings.Repeat("x", 200<<10)
	for i := 0; i < 100; i++ {
		l.Send(Part{Events: []Event{{0, "o", chunk}}})
	}
	if l.Dropped() == 0 || l.size > linkQueueLimit {
		t.Fatalf("dropped %d, held %d", l.Dropped(), l.size)
	}
	if l.queue[len(l.queue)-1].piece != 100 {
		t.Fatal("the newest part was dropped instead of the oldest")
	}
	if l.End(time.Now(), "logoff", 50*time.Millisecond) {
		t.Fatal("an end was delivered without a daemon")
	}
}

func TestRestartWithoutSavedSettingsKeepsOpenSessions(t *testing.T) {
	h := newHarness(t)
	h.poll()
	w := h.login(1000, "a.ivanov", true)
	if err := h.upload(); err != nil {
		t.Fatal(err)
	}
	w.link.Close()
	if err := os.Remove(filepath.Join(h.dir, "status.json")); err != nil {
		t.Fatal(err)
	}
	h.restart() // no settings known: the spooled session must not be ended as policy_off
	again := NewLink(h.dialAs(1000), w.link.start, nil)
	if err := again.Connect(); err != nil || !again.Recording() {
		t.Fatalf("the login did not resume: %v", err)
	}
	if err := h.upload(); err != nil {
		t.Fatal(err)
	}
	for _, r := range func() []SessionReport { r, _, _ := h.stub.snapshot(); return r }() {
		if r.EndedAt != "" {
			t.Fatalf("ended without settings: %+v", r)
		}
	}
}
