package recorder

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

// Limits of a part of POST /api/v1/agents/session-terminal.
const (
	MaxPartOutput = 256 << 10        // output in one part
	MaxPartSpan   = 10 * time.Second // time from the first event of a part to its close
	MaxBody       = 1 << 20          // the whole request body
	// bodyBudget is how much the encoded events of one part may take, leaving room for the rest of the body.
	bodyBudget = 900 << 10
	// maxPiece is the most output one event carries; even fully escaped it stays well inside bodyBudget.
	maxPiece = 32 << 10
	// eventOverhead bounds what an event adds besides its text: brackets, offset, code, quotes, commas.
	eventOverhead = 40
)

// Event codes. There is deliberately no code for keyboard input: the server refuses "i" and the recorder never makes it.
const (
	CodeOutput = "o"
	CodeResize = "r"
)

// Event is one entry of a part: seconds from the start of the part, the code and the data, in JSON [0.84, "o", "text"].
type Event struct {
	Offset float64
	Code   string
	Data   string
}

// MarshalJSON writes the event as a three-element array.
func (e Event) MarshalJSON() ([]byte, error) {
	out := []byte{'['}
	out = strconv.AppendFloat(out, e.Offset, 'f', -1, 64)
	out = append(out, ',')
	code, err := json.Marshal(e.Code)
	if err != nil {
		return nil, err
	}
	out = append(out, code...)
	out = append(out, ',')
	var data bytes.Buffer
	encoder := json.NewEncoder(&data)
	encoder.SetEscapeHTML(false) // "<" stays one byte; the size estimate of a part counts on it only as an upper bound
	if err := encoder.Encode(e.Data); err != nil {
		return nil, err
	}
	out = append(out, bytes.TrimRight(data.Bytes(), "\n")...)
	return append(out, ']'), nil
}

// UnmarshalJSON reads the three-element array.
func (e *Event) UnmarshalJSON(raw []byte) error {
	var items []json.RawMessage
	if err := json.Unmarshal(raw, &items); err != nil {
		return err
	}
	if len(items) != 3 {
		return errors.New("an event has three elements")
	}
	if err := json.Unmarshal(items[0], &e.Offset); err != nil {
		return fmt.Errorf("event offset: %w", err)
	}
	if err := json.Unmarshal(items[1], &e.Code); err != nil {
		return fmt.Errorf("event code: %w", err)
	}
	if err := json.Unmarshal(items[2], &e.Data); err != nil {
		return fmt.Errorf("event data: %w", err)
	}
	return nil
}

// Part is the body of POST /api/v1/agents/session-terminal. The wrapper fills the times, the size and the events;
// the daemon adds the session and the number when it takes the part into its spool.
type Part struct {
	SessionID string  `json:"session_id"`
	Seq       int     `json:"seq"`
	StartedAt string  `json:"started_at"`
	Width     int     `json:"width"`
	Height    int     `json:"height"`
	Events    []Event `json:"events"`
}

// Encode gives the request body: compact JSON without HTML escaping, so "<" costs one byte and not six.
func (p *Part) Encode() ([]byte, error) {
	var out bytes.Buffer
	encoder := json.NewEncoder(&out)
	encoder.SetEscapeHTML(false)
	if err := encoder.Encode(p); err != nil {
		return nil, err
	}
	return bytes.TrimRight(out.Bytes(), "\n"), nil
}

// Output is the number of bytes of terminal output the part carries.
func (p *Part) Output() int {
	n := 0
	for _, e := range p.Events {
		if e.Code == CodeOutput {
			n += len(e.Data)
		}
	}
	return n
}

// Builder cuts the output of one terminal into parts: a part closes when it holds MaxPartOutput bytes of output or
// MaxPartSpan has passed since its first event. A UTF-8 character split between two reads is held back until it is
// complete, so no event ever ends in the middle of a character; bytes that are not UTF-8 become U+FFFD.
type Builder struct {
	width, height int
	carry         []byte // the start of a character whose remaining bytes have not been read yet
	current       *Part
	started       time.Time // moment of the first event of the current part, with its monotonic reading
	last          float64   // offset of the latest event, so offsets never go back
	output        int
	encoded       int
	done          []Part
}

// NewBuilder starts with the size the terminal has at the beginning.
func NewBuilder(width, height int) *Builder {
	return &Builder{width: width, height: height}
}

// Size is the current size of the terminal.
func (b *Builder) Size() (int, int) { return b.width, b.height }

// Output adds what the terminal displayed at the given moment.
func (b *Builder) Output(at time.Time, data []byte) {
	if len(data) == 0 {
		return
	}
	joined := append(append([]byte(nil), b.carry...), data...)
	complete, rest := splitUTF8(joined)
	b.carry = append(b.carry[:0], rest...)
	b.text(at, strings.ToValidUTF8(string(complete), "�"))
}

// Resize notes a new size of the terminal. With no part open the next part simply starts with the new size.
func (b *Builder) Resize(at time.Time, width, height int) {
	if width == b.width && height == b.height {
		return
	}
	b.Tick(at)
	b.width, b.height = width, height
	if b.current != nil {
		b.add(at, CodeResize, fmt.Sprintf("%dx%d", width, height))
	}
}

// Tick closes the current part once MaxPartSpan has passed since its first event; call it about once a second.
func (b *Builder) Tick(at time.Time) {
	if b.current != nil && at.Sub(b.started) >= MaxPartSpan {
		b.close()
	}
}

// Flush closes the current part with whatever is held back; for the end of the session or of the recording.
func (b *Builder) Flush(at time.Time) {
	if len(b.carry) > 0 {
		carry := strings.ToValidUTF8(string(b.carry), "�")
		b.carry = b.carry[:0]
		b.text(at, carry)
	}
	b.close()
}

// Discard forgets the current part and what is held back, for a recording that was stopped.
func (b *Builder) Discard() {
	b.current, b.carry, b.output, b.encoded = nil, b.carry[:0], 0, 0
}

// Take hands over the closed parts.
func (b *Builder) Take() []Part {
	done := b.done
	b.done = nil
	return done
}

func (b *Builder) text(at time.Time, text string) {
	for text != "" {
		b.Tick(at)
		limit := min(maxPiece, MaxPartOutput-b.output)
		piece := cutRunes(text, limit)
		if piece == "" || (b.current != nil && b.encoded+jsonTextLen(piece)+eventOverhead > bodyBudget) {
			b.close()
			continue
		}
		b.add(at, CodeOutput, piece)
		b.output += len(piece)
		text = text[len(piece):]
		if b.output >= MaxPartOutput {
			b.close()
		}
	}
}

func (b *Builder) add(at time.Time, code, data string) {
	if b.current == nil {
		b.current = &Part{StartedAt: Stamp(at), Width: b.width, Height: b.height, Events: []Event{}}
		b.started, b.last = at, 0
	}
	offset := math.Round(at.Sub(b.started).Seconds()*1e6) / 1e6
	offset = max(offset, b.last)
	b.last = offset
	b.current.Events = append(b.current.Events, Event{Offset: offset, Code: code, Data: data})
	b.encoded += jsonTextLen(data) + eventOverhead
}

func (b *Builder) close() {
	if b.current != nil && len(b.current.Events) > 0 {
		b.done = append(b.done, *b.current)
	}
	b.current, b.output, b.encoded = nil, 0, 0
}

// splitUTF8 separates a character cut off at the end of the bytes (a valid start with bytes still to come).
func splitUTF8(data []byte) (complete, rest []byte) {
	for back := 1; back <= utf8.UTFMax-1 && back <= len(data); back++ {
		c := data[len(data)-back]
		if c < utf8.RuneSelf {
			break // ASCII: nothing is cut off
		}
		if utf8.RuneStart(c) {
			if !utf8.FullRune(data[len(data)-back:]) {
				return data[:len(data)-back], data[len(data)-back:]
			}
			break
		}
	}
	return data, nil
}

// cutRunes returns the longest prefix of text of at most limit bytes that ends on a character boundary;
// empty when not even the first character fits.
func cutRunes(text string, limit int) string {
	if len(text) <= limit {
		return text
	}
	end := limit
	for end > 0 && !utf8.RuneStart(text[end]) {
		end--
	}
	return text[:end]
}

// jsonTextLen is an upper bound of the length of text as a JSON string.
func jsonTextLen(text string) int {
	n := 2
	for _, r := range text {
		switch {
		case r == '"' || r == '\\' || r == '\n' || r == '\r' || r == '\t':
			n += 2
		case r < 0x20 || r == '<' || r == '>' || r == '&' || r == 0x2028 || r == 0x2029:
			n += 6
		default:
			n += utf8.RuneLen(r)
		}
	}
	return n
}
