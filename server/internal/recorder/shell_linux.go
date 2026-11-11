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
	noticeAway      = "[University DLP] Регистратор сеансов недоступен: сеанс не записывается. Служба ИБ узнает об этом.\r\n"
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
	tty := !plan.SFTP && term.IsTerminal(int(os.Stdin.Fd())) && term.IsTerminal(int(os.Stdout.Fd()))
	username := getenv("USER")
	if username == "" {
		username = getenv("LOGNAME")
	}
	start := Message{Login: NewUUID(), Username: username, ClientAddress: ClientAddress(getenv), StartedAt: Stamp(time.Now()), Terminal: tty}
	relay := &relay{tty: tty}
	link := NewLink(func() (net.Conn, error) { return net.DialTimeout("unix", o.Socket, 2*time.Second) }, start, relay.state)
	relay.link = link
	if err := link.Connect(); err != nil {
		if o.FailClosed {
			warn(fmt.Sprintf("login of %s from %s refused: the session daemon is unreachable (%v)", username, start.ClientAddress, err))
			fmt.Fprint(os.Stderr, noticeRefused)
			return 1
		}
		warn(fmt.Sprintf("login of %s from %s not recorded: the session daemon is unreachable (%v)", username, start.ClientAddress, err))
		if tty {
			fmt.Fprint(os.Stderr, noticeAway)
		}
		link.KeepTrying()
	}
	if !tty {
		return runPlain(plan, link)
	}
	return relay.run(plan)
}

// runPlain runs a command without a terminal (scp, sftp, rsync, "ssh host command") on the session's own
// descriptors: nothing is copied or recorded, the wrapper only waits to report the end.
func runPlain(plan Plan, link *Link) int {
	cmd := &exec.Cmd{Path: plan.Path, Args: plan.Args, Env: os.Environ(), Stdin: os.Stdin, Stdout: os.Stdout, Stderr: os.Stderr}
	signals := make(chan os.Signal, 4)
	signal.Notify(signals, syscall.SIGHUP, syscall.SIGTERM, syscall.SIGINT, syscall.SIGQUIT)
	if err := cmd.Start(); err != nil {
		fmt.Fprintln(os.Stderr, "dlp-session-recorder:", err)
		link.End(time.Now(), "logoff", 2*time.Second)
		return 127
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
	err := cmd.Wait()
	signal.Stop(signals)
	reason := "logoff"
	if hangup.Load() {
		reason = "disconnect"
	}
	link.End(time.Now(), reason, 2*time.Second)
	return exitStatus(cmd, err)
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
	r.link.End(time.Now(), reason, 3*time.Second)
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
