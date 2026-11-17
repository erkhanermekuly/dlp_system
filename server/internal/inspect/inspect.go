// Package inspect reads what a file says, whatever it is called (ТЗ 2.1, CI-04, CI-05, CI-08, CI-09). It runs only
// inside a short-lived process — the worker of the server (dlp-server inspect-worker), the content module of the
// agent (dlp-inspect) — with no secrets in its environment, a time limit given by the parent, bounded unpacking.
//
// The type of a file is told by its first bytes, not by its extension. Archives (ZIP, RAR, 7z, tar, gzip, bzip2, xz)
// are opened and every member is read the same way, archives inside archives too, within limits of depth, size,
// number of members and time. Text on pictures and scans is read by Tesseract when it is installed on the server
// (Kazakh, Russian and English). What cannot be read is told apart — encrypted, damaged, unsupported — so that a
// policy can decide whether such a file may leave (condition «Содержимое не проверено»).
//
// The same rules, limits and answers as the parser of the Windows agent (agent-windows/DocumentReader.cs).
package inspect

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"strings"
	"time"
	"unicode/utf8"

	"universitydlp/internal/core"
)

// Request is what the server sends to the worker; Result is what comes back.
type Request struct {
	Filename string `json:"filename"`
	Data     string `json:"data"` // base64
}

type Result struct {
	Status string `json:"status"` // inspected | not_inspected
	Reason string `json:"reason,omitempty"`
	// Text is handed to the rules on words and expressions; it is never stored.
	Text   string `json:"text,omitempty"`
	Format string `json:"format,omitempty"`
	// Classifications are counted over every document of the file (an archive holds many), each value once.
	Classifications []core.M `json:"classifications,omitempty"`
	KeyContainers   []string `json:"key_containers,omitempty"`
	OCR             bool     `json:"ocr,omitempty"`
	Documents       int      `json:"archive_documents,omitempty"`
	Members         int      `json:"archive_members,omitempty"`
	Partial         bool     `json:"partial,omitempty"`
	UnreadEncrypted int      `json:"unread_encrypted,omitempty"`
	UnreadDamaged   int      `json:"unread_damaged,omitempty"`
	UnreadLimit     int      `json:"unread_limit,omitempty"`
	Limit           string   `json:"limit,omitempty"`
}

const (
	// MaxDocumentBytes is the largest document, or member of an archive, read into memory.
	MaxDocumentBytes = 25 << 20
	maxUnpacked      = 160 << 20
	maxMembers       = 2000
	// An archive in an archive: a .tar.gz is two levels, a ZIP inside it a third.
	maxDepth       = 5
	maxText        = 400000
	maxPictures    = 10
	picturesPerDoc = 5
	smallPicture   = 30 << 10
)

// Limits are the times a reader gives itself. Whoever runs the reader stops it by force some time later, and then
// nothing it found is known: so the reader ends its work before that and says how far it came.
type Limits struct {
	// Deadline: no further member of an archive and no further page is begun after this time; what was left out
	// is told as «time_limit».
	Deadline time.Duration
	// ReadingTime: no further picture is read after this time.
	ReadingTime time.Duration
}

// ServerLimits are those of the worker of the server, which its parent stops after 15 seconds.
var ServerLimits = Limits{Deadline: 12 * time.Second, ReadingTime: 10 * time.Second}

// maxDocumentRunes is the longest text of one document the detectors search.
const maxDocumentRunes = core.MaxTallyRunes

// MaxRequestBytes bounds what the worker reads from its input: a document of MaxDocumentBytes in base64 and the JSON around it.
const MaxRequestBytes = MaxDocumentBytes/3*4 + 1<<20

type reader struct {
	tally                                                              *core.Tally
	text                                                               strings.Builder
	textRunes                                                          int
	keys                                                               []string
	documents, encrypted, damaged, unsupported, skipped, members, seen int
	pictures                                                           int
	unpacked                                                           int64
	limit                                                              string
	ocr, ocrMissing                                                    bool
	format                                                             string
	started                                                            time.Time
	limits                                                             Limits
	engine                                                             *ocrEngine
	// progress, when set, is told after every document what the answer would be if the reading stopped there.
	progress func(Result)
}

func newReader(limits Limits) *reader {
	return &reader{tally: core.NewTally(), started: time.Now(), limits: limits, engine: findOCR()}
}

func (r *reader) late() bool { return time.Since(r.started) > r.limits.Deadline }

// checkpoint tells the caller what is known so far, as the answer of a reading that ran out of time here: a caller
// that must answer by a certain moment answers with it when the reader is still busy then.
func (r *reader) checkpoint() {
	if r.progress == nil {
		return
	}
	skipped, limit := r.skipped, r.limit
	r.skip("time_limit")
	r.progress(r.result())
	r.skipped, r.limit = skipped, limit
}

func (r *reader) skip(limit string) {
	r.skipped++
	if r.limit == "" {
		r.limit = limit
	}
}

func (r *reader) addText(content string) {
	if strings.TrimSpace(content) == "" {
		return
	}
	r.tally.Add(content)
	if r.textRunes >= maxText {
		return
	}
	if r.text.Len() > 0 {
		r.text.WriteString("\n\n")
	}
	room := maxText - r.textRunes
	if n := utf8.RuneCountInString(content); n > room {
		content = string([]rune(content)[:room])
	}
	r.textRunes += utf8.RuneCountInString(content)
	r.text.WriteString(content)
}

func (r *reader) addKeys(data []byte) {
	kinds := core.KeyContainers(data)
	if len(kinds) == 0 {
		return
	}
	if len(r.keys) < 100 {
		r.keys = append(r.keys, kinds...)
	}
	r.tally.AddKeyContainers(len(kinds))
}

func isArchive(kind string) bool {
	switch kind {
	case "zip", "rar", "7z", "tar", "gzip", "bzip2", "xz":
		return true
	}
	return false
}

// Inspect reads a whole file held in memory.
func Inspect(data []byte) Result {
	r := newReader(ServerLimits)
	r.addKeys(data)
	r.format = Detect(data)
	if isArchive(r.format) {
		r.unpack(bytes.NewReader(data), int64(len(data)), r.format, 1)
	} else {
		r.read(data, r.format, 0, false)
	}
	return r.result()
}

// read reads one document or archive held in memory. A parser that panics on a hostile file marks it damaged.
func (r *reader) read(data []byte, kind string, depth int, cut bool) {
	defer func() {
		if recover() != nil {
			r.damaged++
		}
	}()
	switch kind {
	case "text":
		r.addText(DecodeText(data, cut))
		r.documents++
	case "pdf":
		r.readPDF(data)
	case "docx", "xlsx", "pptx":
		r.readOffice(data)
	case "odt", "ods", "odp":
		r.readOpenDocument(data)
	case "rtf":
		r.addText(RTFText(data, core.MaxTallyRunes))
		r.documents++
	case "picture":
		if r.engine == nil {
			r.ocrMissing = true
			return
		}
		if text := r.readPicture(data); text != "" {
			r.addText(text)
			r.documents++
		} else {
			r.unsupported++
		}
	case "ms_office_encrypted":
		r.encrypted++
	default:
		if isArchive(kind) {
			r.unpack(bytes.NewReader(data), int64(len(data)), kind, depth+1)
			return
		}
		r.unsupported++
	}
}

// readPicture reads text on one picture within the number and the time allowed.
func (r *reader) readPicture(picture []byte) string {
	if r.engine == nil || r.pictures >= maxPictures {
		return ""
	}
	left := r.limits.ReadingTime - time.Since(r.started)
	if left <= time.Second {
		r.skip("time_limit")
		return ""
	}
	r.pictures++
	text := r.engine.read(picture, left)
	if text != "" {
		r.ocr = true
	}
	return text
}

func (r *reader) result() Result {
	counts := r.tally.Result()
	out := Result{Format: r.format, Classifications: counts, KeyContainers: r.keys, OCR: r.ocr}
	switch {
	case len(counts) > 0:
		out.Status = "inspected"
	case r.encrypted > 0:
		out.Status, out.Reason = "not_inspected", "encrypted"
	case r.damaged > 0:
		out.Status, out.Reason = "not_inspected", "damaged"
	case r.skipped > 0:
		out.Status, out.Reason = "not_inspected", r.limit
	case r.documents > 0 && r.text.Len() > 0:
		out.Status = "inspected"
	case r.ocrMissing:
		out.Status, out.Reason = "not_inspected", "ocr_unavailable"
	case r.documents > 0:
		out.Status, out.Reason = "not_inspected", "no_extractable_text"
	case isArchive(r.format) && r.members == 0:
		out.Status, out.Reason = "not_inspected", "empty_archive"
	default:
		out.Status, out.Reason = "not_inspected", "unsupported_format"
	}
	if out.Status == "inspected" {
		out.Text = r.text.String()
	}
	if isArchive(r.format) {
		out.Documents, out.Members = r.documents, r.members
	}
	if r.encrypted > 0 || r.damaged > 0 || r.skipped > 0 {
		out.Partial = true
		out.UnreadEncrypted, out.UnreadDamaged, out.UnreadLimit, out.Limit = r.encrypted, r.damaged, r.skipped, r.limit
	}
	return out
}

// Worker serves one request: JSON on input, JSON on output. It never fails; a problem is a "not_inspected" answer.
func Worker(input io.Reader, output io.Writer) {
	result := Result{Status: "not_inspected", Reason: "parser_failed"}
	defer func() {
		if recover() != nil {
			result = Result{Status: "not_inspected", Reason: "parser_failed"}
		}
		_ = json.NewEncoder(output).Encode(result)
	}()
	var request Request
	data, err := io.ReadAll(io.LimitReader(input, MaxRequestBytes+1))
	if err == nil && len(data) > MaxRequestBytes {
		err = errors.New("size_limit")
	}
	if err == nil {
		err = json.Unmarshal(data, &request)
	}
	var raw []byte
	if err == nil {
		raw, err = base64.StdEncoding.DecodeString(request.Data)
	}
	if err != nil {
		result.Reason = "size_limit"
		if err.Error() != "size_limit" {
			result.Reason = "parser_failed"
		}
		return
	}
	if len(raw) > MaxDocumentBytes {
		result.Reason = "size_limit"
		return
	}
	result = Inspect(raw)
}

// Describe adds what a result tells about the file to the details of an event or a check.
func Describe(result Result, details core.M) {
	details["detected_format"] = result.Format
	if result.Documents > 0 || result.Members > 0 {
		details["archive_documents"], details["archive_members"] = result.Documents, result.Members
	}
	if result.Partial {
		details["partial"] = true
		details["unread_encrypted"], details["unread_damaged"], details["unread_limit"] = result.UnreadEncrypted, result.UnreadDamaged, result.UnreadLimit
		if result.Limit != "" {
			details["limit"] = result.Limit
		}
	}
	if result.OCR {
		details["ocr"] = true
	}
}

