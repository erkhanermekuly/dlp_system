//go:build linux

package recorder

import (
	"errors"
	"fmt"
	"io"
	"log/syslog"
	"net"
	"os"
	"os/exec"
	"os/signal"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
	"golang.org/x/term"
)

// Messages shown to the person logging in.
const (
	noticeRecording = "\r\n[University DLP] Сеанс записывается: сохраняется вывод терминала. Ввод с клавиатуры не записывается.\r\n"
	noticeAway      = "[University DLP] Регистратор сеансов недоступен. Вывод сохраняется и будет передан, если он вернётся до конца сеанса; служба ИБ узнает о входе.\r\n"
	noticeRefused   = "[University DLP] Вход запрещён: регистратор сеансов не работает. Обратитесь к администратору сервера.\r\n"
)

// warn writes to the authentication log of the system (and to stderr when asked).
func warn(message string) {
	if w, err := syslog.New(syslog.LOG_WARNING|syslog.LOG_AUTHPRIV, "dlp-session-recorder"); err == nil {
		_ = w.Warning(message)
		w.Close()
	}
}

// RunShell is the ForceCommand wrapper: it reports the login to the daemon, starts what the client asked for and,
// with a terminal, relays it through a pseudo-terminal of its own whose output is recorded. It returns the exit
// status for sshd.
func RunShell(o ShellOptions) int {
	getenv := os.Getenv
	sftp := o.SFTPServer
	if sftp == "" {
		sftp = FindSFTPServer(func(p string) bool { info, err := os.Stat(p); return err == nil && !info.IsDir() })
	}
	plan, err := PlanCommand(getenv("SHELL"), getenv("SSH_ORIGINAL_COMMAND"), sftp)
	if err != nil {
		fmt.Fprintln(os.Stderr, "dlp-session-recorder:", err)
		warn(err.Error())
		return 1
	}
	tty := !plan.Transfer() && term.IsTerminal(int(os.Stdin.Fd())) && term.IsTerminal(int(os.Stdout.Fd()))
	username := getenv("USER")
	if username == "" {
		username = getenv("LOGNAME")
	}
	start := Message{Login: NewUUID(), Username: username, ClientAddress: ClientAddress(getenv), StartedAt: Stamp(time.Now()), Terminal: tty,
		Command: plan.Command}
	relay := &relay{tty: tty}
	link := NewLink(func() (net.Conn, error) { return net.DialTimeout("unix", o.Socket, 2*time.Second) }, start, relay.state)
	relay.link = link
	if err := link.Connect(); err != nil {
		if o.FailClosed {
			warn(fmt.Sprintf("login of %s from %s refused: the session daemon is unreachable (%v)", username, start.ClientAddress, err))
			fmt.Fprint(os.Stderr, noticeRefused)
			return 1
		}
		warn(fmt.Sprintf("login of %s from %s: the session daemon is unreachable (%v); output kept until it answers", username, start.ClientAddress, err))
		if tty {
			fmt.Fprint(os.Stderr, noticeAway)
		}
		// Recorded in memory until the daemon answers; it then takes what it is to record and drops the rest.
		link.Assume()
		link.KeepTrying()
	}
	if !tty {
		return runPlain(plan, link)
	}
	return relay.run(plan)
}

// endWait is how long the wrapper waits at the end for the daemon to take the end and the last parts: a little when
// it is there, longer when it is away, so that a daemon restarting (systemd restarts it at once) still gets them.
func endWait(link *Link) time.Duration {
	if link.Connected() {
		return 3 * time.Second
	}
	return 12 * time.Second
}

// plainLimit bounds what is recorded of the output of one login without a terminal.
const plainLimit = 16 << 20

// plainRecorder records the output of a login without a terminal ("ssh -T", "ssh host command"): text as it is
// (with bare line feeds made into the terminal's CR LF so the replay looks like a terminal), binary data only by
// its size, and nothing beyond plainLimit.
type plainRecorder struct {
	link     *Link
	mu       sync.Mutex
	builder  *Builder
	recorded int
	binary   int
	stopped  bool
}

func newPlainRecorder(link *Link) *plainRecorder {
	return &plainRecorder{link: link, builder: NewBuilder(plainWidth, plainHeight)}
}

const plainWidth, plainHeight = 120, 40

// note records a line of the recorder's own, in brackets so the replay tells it from output.
func (r *plainRecorder) note(text string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.link.Recording() {
		r.builder.Output(time.Now(), []byte(text+"\r\n"))
	}
	r.flushLocked(false)
}

// output takes what the program wrote.
func (r *plainRecorder) output(data []byte) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.stopped || !r.link.Recording() {
		return
	}
	now := time.Now()
	if IsBinary(data) {
		r.binary += len(data)
		return
	}
	r.flushBinaryLocked(now)
	if r.recorded+len(data) > plainLimit {
		r.builder.Output(now, []byte("\r\n[University DLP: запись вывода остановлена, записано больше 16 МБ]\r\n"))
		r.stopped = true
		r.flushLocked(false)
		return
	}
	r.recorded += len(data)
	r.builder.Output(now, CRLF(data))
	r.flushLocked(false)
}

func (r *plainRecorder) flushBinaryLocked(now time.Time) {
	if r.binary > 0 {
		r.builder.Output(now, []byte(fmt.Sprintf("[двоичные данные: %d байт]\r\n", r.binary)))
		r.binary = 0
	}
}

func (r *plainRecorder) tick() {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.link.Recording() {
		r.builder.Tick(time.Now())
	}
	r.flushLocked(false)
}

func (r *plainRecorder) finish() {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.link.Recording() {
		r.flushBinaryLocked(time.Now())
	}
	r.flushLocked(true)
}

func (r *plainRecorder) flushLocked(all bool) {
	if !r.link.Recording() {
		r.builder.Discard()
		return
	}
	if all {
		r.builder.Flush(time.Now())
	}
	for _, p := range r.builder.Take() {
		r.link.Send(p)
	}
}

// tee copies a program's output to where it belongs and to the recorder.
func tee(from io.Reader, to *os.File, rec func([]byte), done *sync.WaitGroup) {
	defer done.Done()
	buffer := make([]byte, 32<<10)
	for {
		n, err := from.Read(buffer)
		if n > 0 {
			_, _ = to.Write(buffer[:n])
			rec(buffer[:n])
		}
		if err != nil {
			return
		}
	}
}

// runPlain runs what a login without a terminal asked for. A command or a shell (ssh host command, ssh -T) has its
// output recorded while it passes to the client. A file transfer keeps the session's own descriptors, since its
// output is protocol data: the recording holds the command and, for SFTP, sftp-server's log of file operations.
// Keyboard input is never copied.
func runPlain(plan Plan, link *Link) int {
	rec := newPlainRecorder(link)
	cmd := &exec.Cmd{Path: plan.Path, Args: plan.Args, Env: os.Environ(), Stdin: os.Stdin, Stdout: os.Stdout, Stderr: os.Stderr}
	var copies sync.WaitGroup
	var pipes []*os.File
	pipe := func(to *os.File, record func([]byte)) (*os.File, error) {
		r, w, err := os.Pipe()
		if err != nil {
			return nil, err
		}
		pipes = append(pipes, w)
		copies.Add(1)
		go tee(r, to, record, &copies)
		return w, nil
	}
	var err error
	switch plan.Kind {
	case KindSFTP:
		rec.note("[передача файлов по SFTP] " + plan.Command)
		// sftp-server writes its log of file operations to stderr (-e): recorded, not passed to the client.
		cmd.Stderr, err = pipe(devNull(), func(b []byte) { rec.output(b) })
	case KindTransfer:
		rec.note("[передача файлов] " + plan.Command)
	case KindLogin:
		rec.note("[сеанс без терминала]")
		if cmd.Stdout, err = pipe(os.Stdout, rec.output); err == nil {
			cmd.Stderr, err = pipe(os.Stderr, rec.output)
		}
	default:
		rec.note("$ " + plan.Command)
		if cmd.Stdout, err = pipe(os.Stdout, rec.output); err == nil {
			cmd.Stderr, err = pipe(os.Stderr, rec.output)
		}
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "dlp-session-recorder:", err)
		link.End(time.Now(), "logoff", endWait(link))
		return 1
	}
	signals := make(chan os.Signal, 4)
	signal.Notify(signals, syscall.SIGHUP, syscall.SIGTERM, syscall.SIGINT, syscall.SIGQUIT)
	if err := cmd.Start(); err != nil {
		fmt.Fprintln(os.Stderr, "dlp-session-recorder:", err)
		link.End(time.Now(), "logoff", endWait(link))
		return 127
	}
	for _, w := range pipes {
		w.Close() // the program holds the writing ends now; the copies end when it and its children close them
	}
	var hangup atomic.Bool
	go func() {
		for s := range signals {
			if s == syscall.SIGHUP {
				hangup.Store(true)
			}
			_ = cmd.Process.Signal(s)
		}
	}()
	ticker := time.NewTicker(time.Second)
	stopTicks := make(chan struct{})
	go func() {
		for {
			select {
			case <-ticker.C:
				rec.tick()
			case <-stopTicks:
				return
			}
		}
	}()
	err = cmd.Wait()
	// Programs it left running may keep the output open: the copying is given a moment, not more.
	finished := make(chan struct{})
	go func() { copies.Wait(); close(finished) }()
	select {
	case <-finished:
	case <-time.After(2 * time.Second):
	}
	ticker.Stop()
	close(stopTicks)
	signal.Stop(signals)
	rec.finish()
	reason := "logoff"
	if hangup.Load() {
		reason = "disconnect"
	}
	link.End(time.Now(), reason, endWait(link))
	return exitStatus(cmd, err)
}

func devNull() *os.File {
	f, err := os.OpenFile(os.DevNull, os.O_WRONLY, 0)
	if err != nil {
		return os.Stderr
	}
	return f
}

func exitStatus(cmd *exec.Cmd, err error) int {
	if cmd.ProcessState == nil {
		if err != nil {
			return 127
		}
		return 0
	}
	if status, ok := cmd.ProcessState.Sys().(syscall.WaitStatus); ok && status.Signaled() {
		return 128 + int(status.Signal())
	}
	return cmd.ProcessState.ExitCode()
}

// relay connects the client's terminal (sshd's pty on descriptors 0 and 1) with a pty of the wrapper on which the
// shell runs. Output passes through the recorder; input is copied to the shell and nowhere else.
type relay struct {
	tty  bool
	link *Link

	mu      sync.Mutex // guards builder and writes to stdout
	builder *Builder
	notice  bool
}

// state is called when the daemon switches recording on or off.
func (r *relay) state(record, notice bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.builder == nil {
		r.notice = record && notice // shown once the terminal is set up
		return
	}
	if !record {
		r.builder.Discard()
		return
	}
	if notice {
		_, _ = os.Stdout.WriteString(noticeRecording)
	}
}

func (r *relay) send(parts []Part) {
	for _, p := range parts {
		r.link.Send(p)
	}
}

func (r *relay) run(plan Plan) int {
	master, slave, err := OpenPTY()
	if err != nil {
		fmt.Fprintln(os.Stderr, "dlp-session-recorder:", err)
		warn("cannot allocate a pty: " + err.Error())
		r.link.End(time.Now(), "logoff", 2*time.Second)
		return 1
	}
	defer master.Close()
	in, out := int(os.Stdin.Fd()), int(os.Stdout.Fd())
	width, height := TerminalSize(in)
	_ = CopyTerminalModes(in, int(slave.Fd()))
	_ = SetTerminalSize(int(slave.Fd()), width, height)

	cmd := &exec.Cmd{Path: plan.Path, Args: plan.Args, Env: os.Environ(), Stdin: slave, Stdout: slave, Stderr: slave,
		SysProcAttr: &syscall.SysProcAttr{Setsid: true, Setctty: true, Ctty: 0}}
	if err := cmd.Start(); err != nil {
		slave.Close()
		fmt.Fprintln(os.Stderr, "dlp-session-recorder:", err)
		r.link.End(time.Now(), "logoff", 2*time.Second)
		return 127
	}
	slave.Close() // the shell holds it now; the master reports EIO once every holder is gone

	saved, err := term.MakeRaw(in)
	if err == nil {
		defer term.Restore(in, saved)
	}

	r.mu.Lock()
	r.builder = NewBuilder(width, height)
	if r.notice {
		_, _ = os.Stdout.WriteString(noticeRecording)
	}
	r.mu.Unlock()

	signals := make(chan os.Signal, 8)
	signal.Notify(signals, syscall.SIGWINCH, syscall.SIGHUP, syscall.SIGTERM, syscall.SIGINT, syscall.SIGQUIT)
	defer signal.Stop(signals)

	var hangup sync.Once
	var disconnected atomic.Bool
	hang := func() {
		hangup.Do(func() {
			disconnected.Store(true)
			_ = unix.Kill(-cmd.Process.Pid, unix.SIGHUP) // the shell's process group, as a closing terminal would
		})
	}

	// Keyboard input goes to the shell and nowhere else.
	go func() {
		_, _ = io.Copy(master, os.Stdin)
		hang() // the client's side is gone
	}()

	output := make(chan struct{})
	go func() {
		defer close(output)
		buffer := make([]byte, 32<<10)
		for {
			n, err := master.Read(buffer)
			if n > 0 {
				r.mu.Lock()
				_, werr := writeAll(out, buffer[:n])
				var parts []Part
				if r.link.Recording() {
					r.builder.Output(time.Now(), buffer[:n])
					parts = r.builder.Take()
				}
				r.mu.Unlock()
				r.send(parts)
				if werr != nil {
					hang()
				}
			}
			if err != nil {
				return // EIO: the shell and everything it started have closed the terminal; or the deadline below
			}
		}
	}()

	exited := make(chan error, 1)
	go func() { exited <- cmd.Wait() }()
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	var waitErr error
loop:
	for {
		select {
		case s := <-signals:
			switch s {
			case syscall.SIGWINCH:
				w, h := TerminalSize(in)
				_ = SetTerminalSize(int(master.Fd()), w, h)
				r.mu.Lock()
				r.builder.Resize(time.Now(), w, h)
				parts := r.builder.Take()
				r.mu.Unlock()
				r.send(parts)
			case syscall.SIGHUP:
				hang()
			default:
				_ = cmd.Process.Signal(s)
			}
		case <-ticker.C:
			r.mu.Lock()
			r.builder.Tick(time.Now())
			parts := r.builder.Take()
			r.mu.Unlock()
			r.send(parts)
		case waitErr = <-exited:
			break loop
		}
	}
	// Output the shell wrote just before it ended is still in the pty; programs it left running in the background
	// may keep the terminal open, so the reading stops after a moment.
	_ = master.SetReadDeadline(time.Now().Add(time.Second))
	select {
	case <-output:
	case <-time.After(2 * time.Second):
	}
	r.mu.Lock()
	var parts []Part
	if r.link.Recording() {
		r.builder.Flush(time.Now())
		parts = r.builder.Take()
	}
	r.mu.Unlock()
	r.send(parts)
	reason := "logoff"
	if disconnected.Load() {
		reason = "disconnect"
	}
	r.link.End(time.Now(), reason, endWait(r.link))
	return exitStatus(cmd, waitErr)
}

// writeAll writes to the client's terminal, waiting out EAGAIN should the descriptor be non-blocking.
func writeAll(fd int, data []byte) (int, error) {
	written := 0
	for written < len(data) {
		n, err := unix.Write(fd, data[written:])
		if n > 0 {
			written += n
		}
		if err != nil {
			if errors.Is(err, unix.EINTR) {
				continue
			}
			if errors.Is(err, unix.EAGAIN) {
				time.Sleep(5 * time.Millisecond)
				continue
			}
			return written, err
		}
	}
	return written, nil
}
