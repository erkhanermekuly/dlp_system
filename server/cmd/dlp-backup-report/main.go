// dlp-backup-report tells the University DLP server that a backup or a restore test has finished.
// It sends metadata only (name, size and SHA-256 of the archive), never the archive itself, and is
// started explicitly by the backup job or the operator on the backup host.
//
//	dlp-backup-report --server https://dlp.example --archive /backup/dlp.dump --receipt /backup/dlp.receipt.json
//	                  [--kind backup|restore] [--status succeeded|failed] [--verification "what was checked"]
//
// The token of the backup service is read from DLP_BACKUP_REPORT_TOKEN or from the file named by
// DLP_BACKUP_REPORT_TOKEN_FILE. The receipt keeps the report on disk: a repeated run sends the very
// same report again and the server recognises it, so a retry never produces a second record.
package main

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"universitydlp/internal/cryptomod"
)

type report struct {
	RunID        string `json:"run_id"`
	Kind         string `json:"kind"`
	Status       string `json:"status"`
	OccurredAt   string `json:"occurred_at"`
	ArchiveName  string `json:"archive_name"`
	SHA256       string `json:"sha256"`
	Size         int64  `json:"size"`
	Verification string `json:"verification"`
}

// stop ends the program with a message for the operator.
func stop(message string) {
	fmt.Fprintln(os.Stderr, message)
	os.Exit(1)
}

func check(err error) {
	if err != nil {
		stop("dlp-backup-report: " + err.Error())
	}
}

func uuid4() string {
	var b [16]byte
	cryptomod.Read(b[:])
	b[6] = b[6]&0x0f | 0x40
	b[8] = b[8]&0x3f | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}

// resolved is the path with links followed as far as the file system knows them.
func resolved(path string) string {
	absolute, err := filepath.Abs(path)
	if err != nil {
		return path
	}
	if real, err := filepath.EvalSymlinks(absolute); err == nil {
		return real
	}
	return absolute
}

func samePath(a, b string) bool {
	a, b = resolved(a), resolved(b)
	if runtime.GOOS == "windows" {
		return strings.EqualFold(a, b)
	}
	return a == b
}

// describe computes the report of a finished job from the archive on disk. A failed job may have left no archive.
func describe(archive, kind, status, verification string) report {
	digest := cryptomod.NewDigest()
	var size int64
	file, err := os.Open(archive)
	switch {
	case err == nil:
		size, err = io.Copy(digest, file)
		file.Close()
		check(err)
	case !os.IsNotExist(err):
		check(err)
	case status == "succeeded":
		stop("Successful job requires an existing nonempty archive")
	}
	return report{RunID: uuid4(), Kind: kind, Status: status, OccurredAt: time.Now().UTC().Format("2006-01-02T15:04:05.000000+00:00"),
		ArchiveName: filepath.Base(archive), SHA256: hex.EncodeToString(digest.Sum(nil)), Size: size, Verification: verification}
}

func send(client *http.Client, address, token string, body []byte) error {
	request, err := http.NewRequest(http.MethodPost, address, bytes.NewReader(body))
	if err != nil {
		return err
	}
	request.Header.Set("Authorization", "Bearer "+token)
	request.Header.Set("Content-Type", "application/json")
	response, err := client.Do(request)
	if err != nil {
		return err
	}
	defer response.Body.Close()
	detail, _ := io.ReadAll(io.LimitReader(response.Body, 2000))
	if response.StatusCode < 200 || response.StatusCode > 299 {
		return fmt.Errorf("the server answered %s: %s", response.Status, strings.TrimSpace(string(detail)))
	}
	return nil
}

func main() {
	if len(os.Args) > 1 {
		switch os.Args[1] {
		case "keygen", "seal", "open":
			os.Exit(sealCommand(os.Args[1], os.Args[2:]))
		case "pack-recordings", "unpack-recordings":
			os.Exit(recordingsCommand(os.Args[1], os.Args[2:]))
		}
	}
	flags := flag.NewFlagSet("dlp-backup-report", flag.ExitOnError)
	server := flags.String("server", "", "address of the DLP server (required)")
	archive := flags.String("archive", "", "the archive the job produced or restored (required)")
	kind := flags.String("kind", "backup", "backup or restore")
	status := flags.String("status", "succeeded", "succeeded or failed")
	verification := flags.String("verification", "", "what was checked after a restore")
	receiptPath := flags.String("receipt", "", "Local JSON metadata receipt for safe retries (required)")
	_ = flags.Parse(os.Args[1:])
	usage := func(message string) {
		fmt.Fprintln(os.Stderr, "dlp-backup-report: error: "+message)
		flags.Usage()
		os.Exit(2)
	}
	var missing []string
	for _, required := range []struct{ name, value string }{{"--server", *server}, {"--archive", *archive}, {"--receipt", *receiptPath}} {
		if required.value == "" {
			missing = append(missing, required.name)
		}
	}
	switch {
	case len(missing) > 0:
		usage("the following arguments are required: " + strings.Join(missing, ", "))
	case flags.NArg() > 0:
		usage("unrecognized arguments: " + strings.Join(flags.Args(), " "))
	case *kind != "backup" && *kind != "restore":
		usage("argument --kind: invalid choice: '" + *kind + "' (choose from backup, restore)")
	case *status != "succeeded" && *status != "failed":
		usage("argument --status: invalid choice: '" + *status + "' (choose from succeeded, failed)")
	}

	// The token must not travel in the clear; plain HTTP is for a server on this very host only.
	address, err := url.Parse(*server)
	if err != nil {
		stop("HTTPS required")
	}
	host := strings.ToLower(address.Hostname())
	if address.Scheme != "https" && !(address.Scheme == "http" && (host == "127.0.0.1" || host == "localhost" || host == "::1")) {
		stop("HTTPS required")
	}
	token := os.Getenv("DLP_BACKUP_REPORT_TOKEN")
	if file := os.Getenv("DLP_BACKUP_REPORT_TOKEN_FILE"); token == "" && file != "" {
		content, err := os.ReadFile(file)
		check(err)
		token = strings.TrimSpace(string(content))
	}
	if token == "" {
		stop("Set protected DLP_BACKUP_REPORT_TOKEN or DLP_BACKUP_REPORT_TOKEN_FILE")
	}
	if samePath(*receiptPath, *archive) {
		stop("Receipt must differ from the archive")
	}

	var payload report
	if stored, err := os.ReadFile(*receiptPath); err == nil {
		check(json.Unmarshal(stored, &payload))
		if payload.Kind != *kind || payload.Status != *status || payload.ArchiveName != filepath.Base(*archive) {
			stop("Receipt belongs to a different job; use a new receipt path")
		}
	} else if os.IsNotExist(err) {
		payload = describe(*archive, *kind, *status, *verification)
		encoded, err := json.Marshal(payload)
		check(err)
		check(os.MkdirAll(filepath.Dir(*receiptPath), 0o755))
		// Created exclusively: a receipt that appeared meanwhile belongs to another run and is not overwritten.
		file, err := os.OpenFile(*receiptPath, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
		check(err)
		_, err = file.Write(encoded)
		if closing := file.Close(); err == nil {
			err = closing
		}
		check(err)
	} else {
		check(err)
	}

	body, err := json.Marshal(payload)
	check(err)
	client := &http.Client{Timeout: 30 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	for attempt := 0; ; attempt++ {
		err := send(client, strings.TrimRight(*server, "/")+"/api/v1/operations/backups/report", token, body)
		if err == nil {
			fmt.Println("Backup metadata acknowledged; archive contents were not sent.")
			return
		}
		if attempt == 2 {
			check(err)
		}
		time.Sleep(time.Second << attempt)
	}
}
