package inspect

import (
	"net"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"
)

// TestIsolatedSocket: with DLP_INSPECT_SOCKET the server does not read a document itself, it hands it to the parsers
// listening on the socket (CI-10); a parser that dies or a missing socket is «not inspected», never a crash.
func TestIsolatedSocket(t *testing.T) {
	dir, err := os.MkdirTemp("", "dlp-inspect")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	path := filepath.Join(dir, "inspect.sock")
	listener, err := net.Listen("unix", path)
	if err != nil {
		t.Skip("no unix sockets here:", err)
	}
	var mu sync.Mutex
	served, crash := 0, false
	go func() {
		_ = Serve(listener, 2, func(connection net.Conn) {
			mu.Lock()
			served++
			broken := crash
			mu.Unlock()
			if broken {
				return // the parser process died without an answer
			}
			Worker(connection, connection)
		})
	}()
	defer listener.Close()

	t.Setenv("DLP_INSPECT_SOCKET", path)
	var wg sync.WaitGroup
	results := make([]Result, 5)
	for i := range results {
		wg.Add(1)
		go func() {
			defer wg.Done()
			results[i] = Isolated("заявление.txt", []byte("ИИН студента "+iin+", конфиденциально"))
		}()
	}
	wg.Wait()
	for i, result := range results {
		if result.Status != "inspected" || counts(result)["kz_iin"] != 1 {
			t.Fatalf("document %d through the socket: %+v", i, result)
		}
	}
	mu.Lock()
	if served != len(results) {
		t.Fatalf("parsers served %d documents, want %d", served, len(results))
	}
	crash = true
	mu.Unlock()
	if result := Isolated("a.txt", []byte("текст")); result.Status != "not_inspected" || result.Reason != "parser_failed" {
		t.Fatalf("a parser that died: %+v", result)
	}

	t.Setenv("DLP_INSPECT_SOCKET", filepath.Join(dir, "absent.sock"))
	started := time.Now()
	if result := Isolated("a.txt", []byte("текст")); result.Status != "not_inspected" || result.Reason != "parser_failed" {
		t.Fatalf("no parsers listening: %+v", result)
	}
	if time.Since(started) > 5*time.Second {
		t.Fatal("a missing socket must fail at once")
	}
}
