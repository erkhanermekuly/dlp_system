//go:build linux

package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"os/signal"
	"os/user"
	"path/filepath"
	"strconv"
	"syscall"
	"time"

	"universitydlp/internal/recorder"
)

func isRoot() bool { return os.Geteuid() == 0 }

// giveToService makes the registration readable by the daemon's account only (and root).
func giveToService(path string) error {
	account, err := user.Lookup(serviceAccount)
	if err != nil {
		return nil // no service account: the daemon runs as root
	}
	uid, _ := strconv.Atoi(account.Uid)
	gid, _ := strconv.Atoi(account.Gid)
	if err := os.Chown(path, uid, gid); err != nil {
		return err
	}
	return os.Chmod(path, 0o600)
}

func reachable(socket string) string {
	conn, err := net.DialTimeout("unix", socket, 2*time.Second)
	if err != nil {
		return "not reachable at " + socket + " (" + err.Error() + ")"
	}
	conn.Close()
	return "listening at " + socket
}

type daemonOptions struct {
	identity, state, socket string
	maxBytes                int64
	maxAge                  time.Duration
}

// maxConnections bounds the wrappers served at once.
const maxConnections = 512

func daemon(o daemonOptions, stderr io.Writer) int {
	logger := log.New(stderr, "", 0) // journald adds the time
	id, err := recorder.LoadIdentity(o.identity)
	if err != nil {
		logger.Printf("not registered: %v; run dlp-session-recorder enroll first", err)
		return 1
	}
	client, err := recorder.NewClient(id.Server, id.AgentToken, id.CAFile)
	if err != nil {
		logger.Printf("server %s: %v", id.Server, err)
		return 1
	}
	if err := os.MkdirAll(o.state, 0o700); err != nil {
		logger.Print(err)
		return 1
	}
	// Where the PAM hook (root) leaves its reports while the daemon is not running.
	if err := os.MkdirAll(filepath.Join(o.state, "pam-queue"), 0o700); err != nil {
		logger.Print(err)
		return 1
	}
	spool, err := recorder.OpenSpool(filepath.Join(o.state, "spool"))
	if err != nil {
		logger.Print(err)
		return 1
	}
	spool.MaxBytes, spool.MaxAge = o.maxBytes, o.maxAge
	d, err := recorder.NewDaemon(recorder.DaemonConfig{Client: client, Spool: spool, StatePath: filepath.Join(o.state, "status.json"),
		Lookup: recorder.LookupUser, Log: logger.Printf, Parent: recorder.ParentPID, Alive: recorder.ProcessAlive,
		InCgroup: recorder.InCgroup, PAMQueue: filepath.Join(o.state, "pam-queue")})
	if err != nil {
		logger.Print(err)
		return 1
	}
	// Logins PAM reported while the daemon was not running are known before their wrappers come back.
	d.TakePAMQueue()
	if err := os.MkdirAll(filepath.Dir(o.socket), 0o755); err != nil {
		logger.Print(err)
		return 1
	}
	listener, err := recorder.ListenSocket(o.socket)
	if err != nil {
		logger.Printf("socket %s: %v", o.socket, err)
		return 1
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
	defer stop()
	go func() {
		<-ctx.Done()
		listener.Close()
	}()
	logger.Printf("dlp-session-recorder %s: device %s, server %s, socket %s", recorder.Version, id.EndpointID, id.Server, o.socket)
	go d.Run(ctx)
	slots := make(chan struct{}, maxConnections)
	for {
		conn, err := listener.AcceptUnix()
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				break
			}
			logger.Printf("accept: %v", err)
			time.Sleep(100 * time.Millisecond)
			continue
		}
		uid, pid, err := recorder.PeerCred(conn)
		if err != nil {
			conn.Close()
			continue
		}
		select {
		case slots <- struct{}{}:
			go func() {
				defer func() { <-slots }()
				d.Serve(conn, uid, pid)
			}()
		default:
			conn.Close()
		}
	}
	// Open sessions are not closed: after a restart their wrappers reconnect and recording goes on under the same id.
	d.SaveStatus()
	logger.Print("stopped")
	return 0
}

func pam(o recorder.PAMOptions) int { return recorder.RunPAM(o) }

func loginShell(argv []string) int { return recorder.RunLoginShell(argv) }

func loginShellCommand(args []string, stdout, stderr io.Writer) int {
	return recorder.LoginShellCommand(args, stdout, stderr)
}

func shell(o recorder.ShellOptions) int {
	if o.Socket == "" {
		fmt.Fprintln(os.Stderr, "dlp-session-recorder: no socket")
		return 1
	}
	return recorder.RunShell(o)
}
