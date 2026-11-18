package inspect

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"net"
	"os"
	"os/exec"
	"strconv"
	"sync"
	"time"
)

// ParseTimeout bounds the reading of one document: an archive holds many documents, a scan is read by OCR.
const ParseTimeout = 15 * time.Second

// Isolated reads a document outside the server process: a parser that crashes or hangs on a hostile file cannot take
// the server with it, and it sees nothing of the server (ТЗ 2.1, CI-10).
//
// In the network installation the server hands each document to the local socket DLP_INSPECT_SOCKET, and for every
// connection a separate confined process reads it: on Linux a systemd unit with no network, a throwaway account and
// bounded memory and processor (deployment/ansible, university-dlp-inspect.socket); in Docker a container without a
// network (compose.yaml, «inspect», «dlp-server inspect-serve»). Without the socket — a single computer, the tests — a
// short-lived child process of this same program reads it (dlp-server inspect-worker), with no secrets in its
// environment. The request and the answer are those of Worker.
func Isolated(filename string, data []byte) Result {
	request, _ := json.Marshal(Request{Filename: filename, Data: base64.StdEncoding.EncodeToString(data)})
	if path := os.Getenv("DLP_INSPECT_SOCKET"); path != "" {
		return viaSocket(path, request)
	}
	return viaChild(request)
}

func viaChild(request []byte) Result {
	failed := Result{Status: "not_inspected", Reason: "timeout"}
	program, err := os.Executable()
	if err != nil {
		failed.Reason = "parser_failed"
		return failed
	}
	ctx, cancel := context.WithTimeout(context.Background(), ParseTimeout)
	defer cancel()
	command := exec.CommandContext(ctx, program, "inspect-worker")
	command.Stdin = bytes.NewReader(request)
	command.Env = workerEnvironment()
	output, err := command.Output()
	if err != nil {
		if ctx.Err() == nil {
			failed.Reason = "parser_failed"
		}
		return failed
	}
	return answer(output)
}

// workerEnvironment is all a parser process gets of the environment of the server: where programs and OCR are, and
// nothing else — no database address, no keys.
func workerEnvironment() []string {
	environment := []string{}
	for _, name := range []string{"PATH", "SYSTEMROOT", "WINDIR", "TEMP", "TMP", "LANG", "DLP_TESSERACT", "DLP_OCR_LANGUAGES", "TESSDATA_PREFIX", "LD_LIBRARY_PATH"} {
		if value, set := os.LookupEnv(name); set {
			environment = append(environment, name+"="+value)
		}
	}
	return environment
}

func answer(output []byte) Result {
	var result Result
	if json.Unmarshal(output, &result) != nil || result.Status == "" {
		return Result{Status: "not_inspected", Reason: "parser_failed"}
	}
	return result
}

var (
	slotsOnce sync.Once
	slots     chan struct{}
)

// socketSlots keeps the server from opening more connections than the parsers accept at a time
// (DLP_INSPECT_CONCURRENCY, by default 4): a document waits for a free parser instead of being refused.
func socketSlots() chan struct{} {
	slotsOnce.Do(func() {
		limit, err := strconv.Atoi(os.Getenv("DLP_INSPECT_CONCURRENCY"))
		if err != nil || limit < 1 {
			limit = 4
		}
		slots = make(chan struct{}, limit)
	})
	return slots
}

func viaSocket(path string, request []byte) Result {
	failed := Result{Status: "not_inspected", Reason: "timeout"}
	wait := time.NewTimer(2 * ParseTimeout)
	defer wait.Stop()
	select {
	case socketSlots() <- struct{}{}:
		defer func() { <-socketSlots() }()
	case <-wait.C:
		return failed // every parser is busy for too long
	}
	connection, err := net.DialTimeout("unix", path, 5*time.Second)
	if err != nil {
		noteParsers(err.Error())
		failed.Reason = "parser_failed"
		return failed
	}
	defer connection.Close()
	_ = connection.SetDeadline(time.Now().Add(ParseTimeout + 2*time.Second))
	if _, err := connection.Write(request); err != nil {
		failed.Reason = "parser_failed"
		return failed
	}
	if unix, ok := connection.(*net.UnixConn); ok {
		_ = unix.CloseWrite() // the parser reads to the end of its input
	}
	output, err := io.ReadAll(io.LimitReader(connection, 64<<20))
	if err != nil {
		if timeout, ok := err.(net.Error); !ok || !timeout.Timeout() {
			failed.Reason = "parser_failed"
		}
		return failed
	}
	result := answer(output)
	if result.Reason != "parser_failed" {
		noteParsers("") // a parser started and answered; a document it could not read says nothing of the service
	}
	return result
}

// The state of the isolated parsers for the monitoring (DP-06): documents handed to them tell it; when none came for
// a while, CheckParsers sends an empty one.
var parsers struct {
	sync.Mutex
	at      time.Time
	failure string
}

func noteParsers(failure string) {
	parsers.Lock()
	parsers.at, parsers.failure = time.Now(), failure
	parsers.Unlock()
}

// CheckParsers asks the isolated parsers for an answer unless a document went through them in the last ten
// minutes. The operational monitor calls it between its passes, outside any transaction.
func CheckParsers() {
	path := os.Getenv("DLP_INSPECT_SOCKET")
	if path == "" {
		return
	}
	parsers.Lock()
	recent := time.Since(parsers.at) < 10*time.Minute
	parsers.Unlock()
	if !recent {
		if result := viaSocket(path, []byte(`{"filename":"probe.txt","data":""}`)); result.Reason == "parser_failed" {
			noteParsers("no answer from " + path)
		}
	}
}

// ParsersFailure says why the isolated parsers do not answer, "" when they do or when the server reads documents in
// child processes of its own (no DLP_INSPECT_SOCKET).
func ParsersFailure() string {
	if os.Getenv("DLP_INSPECT_SOCKET") == "" {
		return ""
	}
	parsers.Lock()
	defer parsers.Unlock()
	return parsers.failure
}

// Serve accepts documents on the socket and hands each connection to handle, at most limit at a time; it returns when
// the listener is closed. «dlp-server inspect-serve» uses it in the parser container of Docker.
func Serve(listener net.Listener, limit int, handle func(connection net.Conn)) error {
	busy := make(chan struct{}, max(limit, 1))
	for {
		connection, err := listener.Accept()
		if err != nil {
			return err
		}
		busy <- struct{}{}
		go func() {
			defer func() { <-busy }()
			defer connection.Close()
			_ = connection.SetDeadline(time.Now().Add(ParseTimeout + time.Second))
			handle(connection)
		}()
	}
}

// ChildWorker reads the document of one connection in a child process of this program (dlp-server inspect-worker):
// a parser that crashes or hangs takes only its own process with it.
func ChildWorker(connection net.Conn) {
	program, err := os.Executable()
	if err != nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), ParseTimeout)
	defer cancel()
	command := exec.CommandContext(ctx, program, "inspect-worker")
	command.Stdin = connection
	command.Stdout = connection
	command.Env = workerEnvironment()
	_ = command.Run()
}
