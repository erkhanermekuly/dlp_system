package recorder

import (
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// pam sends one report of the PAM hook as the process of account uid, the way pam_exec runs it.
func (h *harness) pam(uid int, kind string, sshd int, username string) error {
	hook, daemon := net.Pipe()
	go h.daemon().Serve(daemon, uid, 4242)
	m := Message{Type: MsgPAM, PAM: kind, Service: "sshd", Username: username, ClientAddress: "10.10.4.27", PID: sshd}
	return SendPAM(func() (net.Conn, error) { return hook, nil }, &m, time.Second)
}

// connection lays out the processes of one SSH connection: sshd [priv] → sshd user@pts → the wrapper.
func (h *harness) connection(sshd int) (wrapper int) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.parents[sshd+1] = sshd
	h.parents[sshd+2] = sshd + 1
	return sshd + 2
}

// settle lets the PAM wait pass, reaps and delivers.
func (h *harness) settle() []SessionReport {
	h.t.Helper()
	time.Sleep(200 * time.Millisecond)
	h.daemon().Reap()
	if err := h.upload(); err != nil {
		h.t.Fatal(err)
	}
	reports, _, _ := h.stub.snapshot()
	return reports
}

func unrecordedOf(reports []SessionReport) []SessionReport {
	out := []SessionReport{}
	for _, r := range reports {
		if r.Unrecorded != "" {
			out = append(out, r)
		}
	}
	return out
}

func TestPAMLoginJoinedByItsWrapperIsAnOrdinarySession(t *testing.T) {
	h := newHarness(t)
	h.poll()
	wrapperPID := h.connection(500)
	if err := h.pam(0, "open", 500, "a.ivanov"); err != nil {
		t.Fatal(err)
	}
	w := h.loginFrom(1000, wrapperPID, "a.ivanov", true)
	if !w.link.Recording() {
		t.Fatal("not recorded")
	}
	reports := h.settle()
	if len(reports) == 0 || len(unrecordedOf(reports)) != 0 {
		t.Fatalf("reports %+v", reports)
	}
	if err := h.pam(0, "close", 500, "a.ivanov"); err != nil {
		t.Fatal(err)
	}
	if got := unrecordedOf(h.settle()); len(got) != 0 {
		t.Fatalf("a login with its wrapper reported as unrecorded: %+v", got)
	}
}

func TestPAMLoginWithoutWrapperIsReportedUntilItCloses(t *testing.T) {
	h := newHarness(t)
	h.poll()
	h.connection(600)
	if err := h.pam(0, "open", 600, "a.ivanov"); err != nil {
		t.Fatal(err)
	}
	// Another login of the same account, whose wrapper descends from a different sshd, does not cover it.
	other := h.connection(700)
	if err := h.pam(0, "open", 700, "a.ivanov"); err != nil {
		t.Fatal(err)
	}
	h.loginFrom(1000, other, "a.ivanov", true)
	got := unrecordedOf(h.settle())
	if len(got) != 1 || got[0].Username != "a.ivanov" || got[0].Protocol != "ssh" || got[0].ClientAddress != "10.10.4.27" ||
		got[0].Unrecorded != UnrecordedNoRecorder || got[0].EndedAt != "" {
		t.Fatalf("unrecorded reports %+v", got)
	}
	id := got[0].ID
	// While it lasts, every poll reports it again, so the server does not take it for interrupted.
	before := len(unrecordedOf(h.settle()))
	h.poll()
	if after := len(unrecordedOf(h.settle())); after <= before {
		t.Fatalf("not reported again after a poll: %d → %d", before, after)
	}
	if err := h.pam(0, "close", 600, "a.ivanov"); err != nil {
		t.Fatal(err)
	}
	got = unrecordedOf(h.settle())
	last := got[len(got)-1]
	if last.ID != id || last.EndedAt == "" || last.EndReason != "logoff" {
		t.Fatalf("end %+v", last)
	}
	if _, s := h.spoolCount(); s != 1 { // the open wrapper session of the other login is all that is left
		t.Fatalf("%d sessions in the spool", s)
	}
	d := h.daemon()
	d.SaveStatus()
	st, err := ReadStatus(d.cfg.StatePath)
	if err != nil {
		t.Fatal(err)
	}
	if st.PamLogins != 2 || st.Unrecorded != 1 || st.PamOpen != 1 || st.LastPAM == "" {
		t.Fatalf("status %+v", st)
	}
}

func TestPAMConnectionClosedBeforeTheWaitIsReportedEnded(t *testing.T) {
	h := newHarness(t)
	h.poll()
	if err := h.pam(0, "open", 800, "b.petrov"); err != nil {
		t.Fatal(err)
	}
	if err := h.pam(0, "close", 800, "b.petrov"); err != nil {
		t.Fatal(err)
	}
	got := unrecordedOf(h.settle())
	if len(got) != 1 || got[0].EndedAt == "" || got[0].StartedAt == "" {
		t.Fatalf("%+v", got)
	}
}

func TestPAMSshdKilledWithoutCloseEndsTheLogin(t *testing.T) {
	h := newHarness(t)
	h.poll()
	if err := h.pam(0, "open", 900, "b.petrov"); err != nil {
		t.Fatal(err)
	}
	h.settle()
	h.mu.Lock()
	h.dead[900] = true
	h.mu.Unlock()
	got := unrecordedOf(h.settle())
	last := got[len(got)-1]
	if last.EndedAt == "" || last.EndReason != "disconnect" {
		t.Fatalf("%+v", got)
	}
	if d := h.daemon(); len(d.pams) != 0 {
		t.Fatal("the gone connection is still kept")
	}
}

func TestPAMReportsOnlyFromRootAndOnlyForCoveredAccounts(t *testing.T) {
	h := newHarness(t)
	h.poll()
	if err := h.pam(1000, "open", 1100, "root"); err == nil {
		t.Fatal("a user's process invented a login")
	}
	if !strings.Contains(strings.Join(h.logs, "\n"), "only root") {
		t.Fatalf("logs %v", h.logs)
	}
	if err := h.pam(0, "open", 1, "root"); err == nil {
		t.Fatal("a report without an sshd process taken")
	}
	h.stub.set(func(s *stub) {
		s.sessions = `{"scope":"privileged","accounts":["KAZUTB\\a.ivanov"],"interval_seconds":5,"show_indicator":true}`
	})
	h.poll()
	if err := h.pam(0, "open", 1200, "b.petrov"); err != nil {
		t.Fatal(err)
	}
	if err := h.pam(0, "open", 1300, "a.ivanov"); err != nil {
		t.Fatal(err)
	}
	got := unrecordedOf(h.settle())
	if len(got) != 1 || got[0].Username != "a.ivanov" {
		t.Fatalf("only the privileged account is reported: %+v", got)
	}
}

func TestPAMLoginWithoutRecorderSurvivesARestart(t *testing.T) {
	h := newHarness(t)
	h.poll()
	if err := h.pam(0, "open", 1400, "a.ivanov"); err != nil {
		t.Fatal(err)
	}
	id := unrecordedOf(h.settle())[0].ID
	h.restart()
	h.poll()
	if err := h.pam(0, "close", 1400, "a.ivanov"); err != nil {
		t.Fatal(err)
	}
	got := unrecordedOf(h.settle())
	last := got[len(got)-1]
	if last.ID != id || last.EndedAt == "" {
		t.Fatalf("after a restart the login is not ended by its PAM close: %+v", last)
	}
}

// pamWith sends a report with the extra fields the hook fills in.
func (h *harness) pamWith(m Message) error {
	hook, daemon := net.Pipe()
	go h.daemon().Serve(daemon, 0, 4242)
	m.Type, m.Service = MsgPAM, "sshd"
	if m.ClientAddress == "" {
		m.ClientAddress = "10.10.4.27"
	}
	return SendPAM(func() (net.Conn, error) { return hook, nil }, &m, time.Second)
}

func TestPAMMatchesTheWrapperByItsSessionScopeWhenProcIsHidden(t *testing.T) {
	h := newHarness(t)
	h.poll()
	scope := "/user.slice/user-1000.slice/session-41.scope"
	h.mu.Lock()
	h.noProc = true // hidepid: the parents of other accounts' processes cannot be read
	h.cgroups[scope] = []int{2000, 2001, 2005}
	h.mu.Unlock()
	if err := h.pamWith(Message{PAM: "open", Username: "a.ivanov", PID: 2000, Cgroup: scope}); err != nil {
		t.Fatal(err)
	}
	h.loginFrom(1000, 2005, "a.ivanov", true)
	// Another connection without a scope of its own (no pam_systemd) proves nothing and is reported.
	if err := h.pamWith(Message{PAM: "open", Username: "a.ivanov", PID: 3000, Cgroup: "/system.slice/ssh.service"}); err != nil {
		t.Fatal(err)
	}
	got := unrecordedOf(h.settle())
	if len(got) != 1 || got[0].Unrecorded != UnrecordedNoRecorder {
		t.Fatalf("%+v", got)
	}
	d := h.daemon()
	d.mu.Lock()
	claimed := d.pams[2000].claimed
	d.mu.Unlock()
	if !claimed {
		t.Fatal("the wrapper in the session scope was not matched")
	}
}

func TestPAMAccountsThatHaveNoWrapperByDesign(t *testing.T) {
	h := newHarness(t)
	h.poll()
	if err := h.pamWith(Message{PAM: "open", Username: "upload", PID: 4000, Reason: ReasonOwnCommand, Detail: "internal-sftp -d /upload"}); err != nil {
		t.Fatal(err)
	}
	if err := h.pamWith(Message{PAM: "open", Username: "backup", PID: 4100, Reason: ReasonNoShell, Detail: "/usr/sbin/nologin"}); err != nil {
		t.Fatal(err)
	}
	if err := h.pamWith(Message{PAM: "open", Username: "x", PID: 4200, Reason: "made_up"}); err != nil {
		t.Fatal(err)
	}
	got := unrecordedOf(h.settle())
	kinds := map[string]SessionReport{}
	for _, r := range got {
		kinds[r.Username] = r
	}
	if kinds["upload"].Unrecorded != ReasonOwnCommand || kinds["upload"].Detail != "internal-sftp -d /upload" ||
		kinds["backup"].Unrecorded != ReasonNoShell || kinds["x"].Unrecorded != UnrecordedNoRecorder {
		t.Fatalf("%+v", got)
	}
	d := h.daemon()
	d.SaveStatus()
	if st, _ := ReadStatus(d.cfg.StatePath); st.Unrecorded != 1 {
		t.Fatalf("only the unexpected one counts as gone past the recorder: %d", st.Unrecorded)
	}
}

func TestPAMReportsQueuedWhileTheDaemonWasDown(t *testing.T) {
	h := newHarness(t)
	h.poll()
	queue := filepath.Join(h.dir, "pam-queue")
	opened := time.Now().Add(-10 * time.Minute)
	for _, m := range []Message{
		{Type: MsgPAM, PAM: "open", Username: "a.ivanov", ClientAddress: "10.10.4.27", PID: 5000},
		{Type: MsgPAM, PAM: "open", Username: "b.petrov", ClientAddress: "10.10.4.28", PID: 5100},
	} {
		if err := QueuePAM(queue, &m, opened, nil); err != nil {
			t.Fatal(err)
		}
		opened = opened.Add(time.Second)
	}
	closing := Message{Type: MsgPAM, PAM: "close", Username: "b.petrov", PID: 5100}
	if err := QueuePAM(queue, &closing, time.Now().Add(-5*time.Minute), nil); err != nil {
		t.Fatal(err)
	}
	if n := h.daemon().TakePAMQueue(); n != 3 {
		t.Fatalf("%d taken", n)
	}
	if entries, _ := os.ReadDir(queue); len(entries) != 0 {
		t.Fatal("the queue is not emptied")
	}
	// a.ivanov's wrapper comes back within the wait, counted from now and not from the login long ago.
	wrapperPID := h.connection(5000)
	h.loginFrom(1000, wrapperPID, "a.ivanov", true)
	got := unrecordedOf(h.settle())
	if len(got) != 1 || got[0].Username != "b.petrov" || got[0].EndedAt == "" {
		t.Fatalf("%+v", got)
	}
	started, _ := ParseTime(got[0].StartedAt)
	if time.Since(started) < 9*time.Minute {
		t.Fatalf("the login keeps the time PAM saw it: %s", got[0].StartedAt)
	}
}

func TestPAMQueuedLoginWhoseWrapperIsAlreadyBack(t *testing.T) {
	h := newHarness(t)
	h.poll()
	// The wrapper reconnected before the daemon read the queue: it is matched all the same.
	wrapperPID := h.connection(6000)
	h.loginFrom(1000, wrapperPID, "a.ivanov", true)
	m := Message{Type: MsgPAM, PAM: "open", Username: "a.ivanov", ClientAddress: "10.10.4.27", PID: 6000}
	if err := QueuePAM(filepath.Join(h.dir, "pam-queue"), &m, time.Now().Add(-time.Minute), nil); err != nil {
		t.Fatal(err)
	}
	h.daemon().TakePAMQueue()
	if got := unrecordedOf(h.settle()); len(got) != 0 {
		t.Fatalf("%+v", got)
	}
}

func TestPAMHookEnvironment(t *testing.T) {
	env := func(values map[string]string) func(string) string { return func(k string) string { return values[k] } }
	m, ok := PAMReport(env(map[string]string{"PAM_TYPE": "open_session", "PAM_SERVICE": "sshd", "PAM_USER": "a.ivanov", "PAM_RHOST": "10.1.2.3"}), 321)
	if !ok || m.Type != MsgPAM || m.PAM != "open" || m.Username != "a.ivanov" || m.ClientAddress != "10.1.2.3" || m.PID != 321 {
		t.Fatalf("%+v %v", m, ok)
	}
	if m, ok := PAMReport(env(map[string]string{"PAM_TYPE": "close_session", "PAM_SERVICE": "sshd"}), 1); !ok || m.PAM != "close" {
		t.Fatal("close")
	}
	for _, values := range []map[string]string{
		{"PAM_TYPE": "auth", "PAM_SERVICE": "sshd"},
		{"PAM_TYPE": "open_session", "PAM_SERVICE": "sudo"},
		{},
	} {
		if _, ok := PAMReport(env(values), 1); ok {
			t.Fatalf("%v taken", values)
		}
	}
}

func TestParentFromStat(t *testing.T) {
	for stat, want := range map[string]int{
		"812 (sshd) S 801 812 812 0 -1 4194560":              801,
		"905 (bash -c ) x)) S 904 905 905 34816 905 4194304": 904,
	} {
		if got, err := ParentFromStat(stat); err != nil || got != want {
			t.Errorf("%q: %d %v", stat, got, err)
		}
	}
	if _, err := ParentFromStat("garbage"); err == nil {
		t.Error("garbage parsed")
	}
}
