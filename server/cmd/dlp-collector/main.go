// dlp-collector delivers the lines of an existing log (web proxy, mail server, print server) to the
// University DLP server as events of an integration. It observes logs; it never intercepts or blocks traffic.
//
//	dlp-collector --server https://dlp.example --integration-id ID --endpoint-id ID
//	              --file access.log --checkpoint state.json [--format jsonl|squid|postfix-json] [--follow]
//
// The token of the integration is read from the environment variable DLP_INTEGRATION_TOKEN.
// The checkpoint file remembers how far the log was delivered; it moves only after the server
// acknowledged a line, so a line is never lost and a repeated line is recognised by its identifier.
package main

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"universitydlp/internal/collector"
	"universitydlp/internal/cryptomod"
)

// maxLine is the longest log line accepted, with its line break.
const maxLine = 64 << 10

// stop ends the program with a message for the operator.
type stop string

func (s stop) Error() string { return string(s) }

type options struct {
	server, integration, endpoint, file, checkpoint, format string
	follow                                                  bool
}

// checkpoint is the delivery state: which file was read (see identity) and up to which byte.
type checkpoint struct {
	Identity string `json:"identity"`
	Offset   int64  `json:"offset"`
}

func main() {
	o := arguments()
	if err := run(o); err != nil {
		var message stop
		if errors.As(err, &message) {
			fmt.Fprintln(os.Stderr, message)
		} else {
			fmt.Fprintln(os.Stderr, "dlp-collector:", err)
		}
		os.Exit(1)
	}
}

// arguments reads the command line; a mistake in it ends the program with status 2.
func arguments() options {
	var o options
	flags := flag.NewFlagSet("dlp-collector", flag.ContinueOnError)
	flags.StringVar(&o.server, "server", "", "address of the DLP server, https://...")
	flags.StringVar(&o.integration, "integration-id", "", "identifier of the integration")
	flags.StringVar(&o.endpoint, "endpoint-id", "", "identifier of the device the log belongs to")
	flags.StringVar(&o.file, "file", "", "log file to read")
	flags.StringVar(&o.checkpoint, "checkpoint", "", "file that remembers how far the log was delivered")
	flags.StringVar(&o.format, "format", "jsonl", "log format: "+strings.Join(collector.Formats, ", "))
	flags.BoolVar(&o.follow, "follow", false, "keep waiting for new lines")
	refuse := func(message string) {
		fmt.Fprintln(os.Stderr, "dlp-collector: error:", message)
		os.Exit(2)
	}
	if err := flags.Parse(os.Args[1:]); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			os.Exit(0)
		}
		os.Exit(2)
	}
	if flags.NArg() > 0 {
		refuse("unrecognized arguments: " + strings.Join(flags.Args(), " "))
	}
	given := map[string]bool{}
	flags.Visit(func(f *flag.Flag) { given[f.Name] = true })
	var missing []string
	for _, name := range []string{"server", "integration-id", "endpoint-id", "file", "checkpoint"} {
		if !given[name] {
			missing = append(missing, "--"+name)
		}
	}
	if len(missing) > 0 {
		refuse("the following arguments are required: " + strings.Join(missing, ", "))
	}
	if !slices.Contains(collector.Formats, o.format) {
		refuse(fmt.Sprintf("argument --format: invalid choice: '%s' (choose from %s)", o.format, strings.Join(collector.Formats, ", ")))
	}
	return o
}

// resolve makes a path absolute and follows links, so two spellings of one file compare equal.
func resolve(name string) string {
	absolute, err := filepath.Abs(name)
	if err != nil {
		return name
	}
	if target, err := filepath.EvalSymlinks(absolute); err == nil {
		return target
	}
	return absolute
}

func run(o options) error {
	// The token travels with every request: plain HTTP is allowed only to this very machine.
	address, err := url.Parse(o.server)
	if err != nil {
		return stop("HTTPS required")
	}
	host := strings.ToLower(address.Hostname())
	if address.Scheme != "https" && !(address.Scheme == "http" && (host == "127.0.0.1" || host == "localhost" || host == "::1")) {
		return stop("HTTPS required")
	}
	token := os.Getenv("DLP_INTEGRATION_TOKEN")
	if token == "" {
		return stop("Set DLP_INTEGRATION_TOKEN in protected environment")
	}
	source, state := resolve(o.file), resolve(o.checkpoint)
	if source == state || (runtime.GOOS == "windows" && strings.EqualFold(source, state)) {
		return stop("Checkpoint must differ from source log")
	}
	if err := os.MkdirAll(filepath.Dir(o.checkpoint), 0o777); err != nil {
		return err
	}
	var position checkpoint
	if saved, err := os.ReadFile(o.checkpoint); err == nil {
		if err := json.Unmarshal(saved, &position); err != nil {
			return fmt.Errorf("checkpoint %s: %w", o.checkpoint, err)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	out := &sender{
		client: &http.Client{Timeout: 30 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }},
		target: strings.TrimRight(o.server, "/") + "/api/v1/integrations/" + o.integration + "/events/" + o.endpoint,
		token:  token,
	}
	for {
		if err := pass(o, source, &position, out); err != nil {
			return err
		}
		if !o.follow {
			return nil
		}
		time.Sleep(2 * time.Second)
	}
}

// pass delivers what the log holds beyond the checkpoint. The checkpoint moves line by line.
func pass(o options, source string, position *checkpoint, out *sender) error {
	file, err := os.Open(source)
	if err != nil {
		return err
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil {
		return err
	}
	name, err := identity(file)
	if err != nil {
		return err
	}
	// Another file under the same name (rotation) or a shorter one (truncation) is read from its start.
	offset := int64(0)
	if position.Identity == name && info.Size() >= position.Offset {
		offset = position.Offset
	}
	if _, err := file.Seek(offset, io.SeekStart); err != nil {
		return err
	}
	reader := bufio.NewReaderSize(file, 2*maxLine)
	for {
		raw, err := readLine(reader, maxLine+1)
		if err != nil {
			return err
		}
		if len(raw) == 0 {
			return nil
		}
		if len(raw) > maxLine {
			return stop(fmt.Sprintf("Log line exceeds 64 KiB at offset %d; checkpoint not advanced", offset))
		}
		if o.follow && raw[len(raw)-1] != '\n' {
			return nil // the line is still being written
		}
		if !utf8.Valid(raw) {
			return fmt.Errorf("the line at offset %d is not UTF-8; checkpoint not advanced", offset)
		}
		// The place of the line and its content name the event: the same line always gives the same identifier.
		place := fmt.Sprintf("%s:%s:%d:%x", o.integration, name, offset, cryptomod.Sum(raw))
		event, err := collector.ParseLine(o.format, string(raw), place)
		if err != nil {
			return fmt.Errorf("the line at offset %d: %w", offset, err)
		}
		if event != nil {
			if err := out.send(event); err != nil {
				return err
			}
		}
		offset += int64(len(raw))
		*position = checkpoint{Identity: name, Offset: offset}
		if err := save(o.checkpoint, position); err != nil {
			return err
		}
	}
}

// readLine reads through the next line break, at most limit bytes; nothing at the end of the file.
func readLine(reader *bufio.Reader, limit int) ([]byte, error) {
	var line []byte
	for len(line) < limit {
		next, err := reader.ReadByte()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, err
		}
		line = append(line, next)
		if next == '\n' {
			break
		}
	}
	return line, nil
}

// save replaces the checkpoint file in one step, so it is never left half-written.
func save(name string, position *checkpoint) error {
	identity, err := json.Marshal(position.Identity)
	if err != nil {
		return err
	}
	temporary := name + ".tmp"
	if err := os.WriteFile(temporary, fmt.Appendf(nil, `{"identity": %s, "offset": %d}`, identity, position.Offset), 0o666); err != nil {
		return err
	}
	return os.Rename(temporary, name)
}

type sender struct {
	client *http.Client
	target string
	token  string
}

// send posts one event and insists on the acknowledgement of the server (accepted or known already).
func (d *sender) send(event *collector.Event) error {
	body, err := json.Marshal(map[string]any{"events": []*collector.Event{event}})
	if err != nil {
		return err
	}
	request, err := http.NewRequest(http.MethodPost, d.target, bytes.NewReader(body))
	if err != nil {
		return err
	}
	request.Header.Set("Authorization", "Bearer "+d.token)
	request.Header.Set("Content-Type", "application/json")
	response, err := d.client.Do(request)
	if err != nil {
		return err
	}
	defer response.Body.Close()
	answer, err := io.ReadAll(io.LimitReader(response.Body, 1<<20))
	if err != nil {
		return err
	}
	if response.StatusCode < 200 || response.StatusCode > 299 {
		return fmt.Errorf("the server answered %s for %s; checkpoint retained", response.Status, d.target)
	}
	var acknowledged struct {
		Accepted   []string `json:"accepted"`
		Duplicates []string `json:"duplicates"`
	}
	if err := json.Unmarshal(answer, &acknowledged); err != nil {
		return fmt.Errorf("the answer of the server is not JSON: %w", err)
	}
	if !slices.Contains(acknowledged.Accepted, event.EventID) && !slices.Contains(acknowledged.Duplicates, event.EventID) {
		return errors.New("No acknowledgement; checkpoint retained")
	}
	return nil
}
