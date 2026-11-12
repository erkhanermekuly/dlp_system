package recorder

import (
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// SessionState is what the daemon keeps about one session of the protocol until the server has all of it.
type SessionState struct {
	Report    SessionReport `json:"report"`
	Login     string        `json:"login"`             // the login it belongs to; one login gives a second session after policy_off
	UID       int           `json:"uid"`               // the account that opened the login, from the socket peer
	Terminal  bool          `json:"terminal"`          // with a terminal: output is recorded
	NextSeq   int           `json:"next_seq"`          // number of the next part
	LastPiece int64         `json:"last_piece"`        // the wrapper's number of the latest part taken, so a resent part is recognised
	Known     bool          `json:"known"`             // the server accepted a report: its parts may be sent
	Dirty     bool          `json:"dirty"`             // a report is due
	Abandoned bool          `json:"abandoned"`         // the wrapper vanished without an end: no more reports, the server marks it interrupted
	PamPID    int           `json:"pam_pid,omitempty"` // a login without the recorder: the sshd process PAM named
	Updated   string        `json:"updated"`
	version   int           // bumped by every change, so a report answered late does not clear a newer change
}

// Ended tells whether the session has its end.
func (s *SessionState) Ended() bool { return s.Report.EndedAt != "" }

// PartFile is a spooled part. Files are named <intake nanoseconds>-<session>-<seq>.json, so name order is age order.
type PartFile struct {
	Name    string
	Session string
	Seq     int
	Taken   time.Time
	Size    int64
}

// Spool keeps sessions and parts on disk until the server took them: a directory the session users cannot read.
// Limits hold whether or not the server can be reached: parts older than MaxAge are deleted, and while the parts
// take MaxBytes new parts are not taken (the earliest record of a session is kept rather than its latest).
type Spool struct {
	dir      string
	MaxBytes int64
	MaxAge   time.Duration

	mu    sync.Mutex
	bytes int64
	parts int
	last  int64
}

// OpenSpool opens (and creates, mode 0700) the spool directory.
func OpenSpool(dir string) (*Spool, error) {
	for _, sub := range []string{"", "sessions", "parts"} {
		if err := os.MkdirAll(filepath.Join(dir, sub), 0o700); err != nil {
			return nil, err
		}
	}
	s := &Spool{dir: dir, MaxBytes: 500 << 20, MaxAge: 7 * 24 * time.Hour}
	files, err := s.Parts()
	if err != nil {
		return nil, err
	}
	for _, f := range files {
		s.bytes += f.Size
		s.parts++
	}
	return s, nil
}

// Dir is where the spool lives.
func (s *Spool) Dir() string { return s.dir }

// SaveSession writes the state of a session.
func (s *Spool) SaveSession(state *SessionState) error {
	if !IsUUID(state.Report.ID) {
		return errors.New("session id is not a UUID")
	}
	raw, err := json.Marshal(state)
	if err != nil {
		return err
	}
	return WriteFileAtomic(filepath.Join(s.dir, "sessions", state.Report.ID+".json"), raw, 0o600)
}

// Sessions reads every saved session; unreadable files are removed.
func (s *Spool) Sessions() ([]*SessionState, error) {
	entries, err := os.ReadDir(filepath.Join(s.dir, "sessions"))
	if err != nil {
		return nil, err
	}
	out := []*SessionState{}
	for _, entry := range entries {
		name := entry.Name()
		if !strings.HasSuffix(name, ".json") || !IsUUID(strings.TrimSuffix(name, ".json")) {
			continue
		}
		path := filepath.Join(s.dir, "sessions", name)
		raw, err := os.ReadFile(path)
		if err != nil {
			return nil, err
		}
		var state SessionState
		if err := json.Unmarshal(raw, &state); err != nil || state.Report.ID+".json" != name {
			_ = os.Remove(path)
			continue
		}
		out = append(out, &state)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Report.StartedAt < out[j].Report.StartedAt })
	return out, nil
}

// DeleteSession removes a session with all its parts.
func (s *Spool) DeleteSession(id string) error {
	if _, err := s.PurgeParts(id); err != nil {
		return err
	}
	err := os.Remove(filepath.Join(s.dir, "sessions", id+".json"))
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	return err
}

// AddPart spools an encoded part. It returns false, without an error, when the spool is full.
func (s *Spool) AddPart(sessionID string, seq int, body []byte) (bool, error) {
	if !IsUUID(sessionID) {
		return false, errors.New("session id is not a UUID")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.bytes+int64(len(body)) > s.MaxBytes {
		return false, nil
	}
	taken := time.Now().UnixNano()
	if taken <= s.last {
		taken = s.last + 1
	}
	s.last = taken
	name := fmt.Sprintf("%020d-%s-%010d.json", taken, sessionID, seq)
	if err := WriteFileAtomic(filepath.Join(s.dir, "parts", name), body, 0o600); err != nil {
		return false, err
	}
	s.bytes += int64(len(body))
	s.parts++
	return true, nil
}

func parsePartName(name string) (PartFile, bool) {
	// 20 digits, '-', 36 characters of a UUID, '-', 10 digits, ".json"
	if len(name) != 20+1+36+1+10+5 || !strings.HasSuffix(name, ".json") || name[20] != '-' || name[57] != '-' {
		return PartFile{}, false
	}
	nanos, err1 := strconv.ParseInt(name[:20], 10, 64)
	seq, err2 := strconv.Atoi(name[58:68])
	if err1 != nil || err2 != nil || !IsUUID(name[21:57]) {
		return PartFile{}, false
	}
	return PartFile{Name: name, Session: name[21:57], Seq: seq, Taken: time.Unix(0, nanos)}, true
}

// Parts lists the spooled parts, oldest first.
func (s *Spool) Parts() ([]PartFile, error) {
	entries, err := os.ReadDir(filepath.Join(s.dir, "parts"))
	if err != nil {
		return nil, err
	}
	out := []PartFile{}
	for _, entry := range entries {
		file, ok := parsePartName(entry.Name())
		if !ok {
			continue
		}
		if info, err := entry.Info(); err == nil {
			file.Size = info.Size()
		}
		out = append(out, file)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out, nil
}

// ReadPart gives the body of a spooled part.
func (s *Spool) ReadPart(file PartFile) ([]byte, error) {
	return os.ReadFile(filepath.Join(s.dir, "parts", file.Name))
}

// RemovePart deletes a part (sent, or never to be sent).
func (s *Spool) RemovePart(file PartFile) error {
	err := os.Remove(filepath.Join(s.dir, "parts", file.Name))
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	s.mu.Lock()
	s.bytes -= file.Size
	s.parts--
	s.mu.Unlock()
	return nil
}

// PurgeParts deletes every part of a session and returns how many there were.
func (s *Spool) PurgeParts(sessionID string) (int, error) {
	files, err := s.Parts()
	if err != nil {
		return 0, err
	}
	n := 0
	for _, f := range files {
		if f.Session == sessionID {
			if err := s.RemovePart(f); err != nil {
				return n, err
			}
			n++
		}
	}
	return n, nil
}

// Expire deletes parts older than MaxAge and returns how many.
func (s *Spool) Expire(now time.Time) (int, error) {
	files, err := s.Parts()
	if err != nil {
		return 0, err
	}
	n := 0
	for _, f := range files {
		if now.Sub(f.Taken) <= s.MaxAge {
			break // oldest first: the rest is younger
		}
		if err := s.RemovePart(f); err != nil {
			return n, err
		}
		n++
	}
	return n, nil
}

// Usage is the size of the spooled parts.
func (s *Spool) Usage() (bytes int64, parts int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.bytes, s.parts
}

// IsUUID accepts the canonical 8-4-4-4-12 form (lower or upper case).
func IsUUID(value string) bool {
	if len(value) != 36 {
		return false
	}
	for i := 0; i < len(value); i++ {
		c := value[i]
		if i == 8 || i == 13 || i == 18 || i == 23 {
			if c != '-' {
				return false
			}
		} else if !('0' <= c && c <= '9' || 'a' <= c && c <= 'f' || 'A' <= c && c <= 'F') {
			return false
		}
	}
	return true
}

// NewUUID is a random UUID (version 4).
func NewUUID() string {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		panic(err)
	}
	b[6] = b[6]&0x0f | 0x40
	b[8] = b[8]&0x3f | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}
