package recorder

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
	"time"
	"unicode/utf8"
)

var t0 = time.Date(2026, 11, 12, 8, 1, 12, 512000000, time.UTC)

func joined(parts []Part) string {
	var out strings.Builder
	for _, p := range parts {
		for _, e := range p.Events {
			if e.Code == CodeOutput {
				out.WriteString(e.Data)
			}
		}
	}
	return out.String()
}

// checkParts holds every part to the protocol: only "o" and "r", offsets in order inside the span, UTF-8, limits.
func checkParts(t *testing.T, parts []Part) {
	t.Helper()
	for i, p := range parts {
		start, err := ParseTime(p.StartedAt)
		if err != nil {
			t.Fatalf("part %d: started_at %q: %v", i, p.StartedAt, err)
		}
		if err := ValidatePart(&p, start, start.Add(time.Hour)); err != nil {
			t.Fatalf("part %d does not pass the daemon's checks: %v", i, err)
		}
		for _, e := range p.Events {
			if e.Code != CodeOutput && e.Code != CodeResize {
				t.Fatalf("part %d has an event %q", i, e.Code)
			}
		}
		if p.Events[0].Offset != 0 {
			t.Fatalf("part %d: first offset %v, want 0 (offsets count from the part's own start)", i, p.Events[0].Offset)
		}
	}
}

func TestPartClosesAt256KiBOfOutput(t *testing.T) {
	b := NewBuilder(120, 40)
	text := strings.Repeat("abcdefgh", 300<<10/8) // 300 KiB
	for i := 0; i < len(text); i += 4096 {
		b.Output(t0.Add(time.Duration(i)*time.Microsecond), []byte(text[i:min(i+4096, len(text))]))
	}
	b.Flush(t0.Add(time.Second))
	parts := b.Take()
	if len(parts) != 2 {
		t.Fatalf("%d parts, want 2", len(parts))
	}
	if got := parts[0].Output(); got != MaxPartOutput {
		t.Fatalf("first part holds %d bytes, want exactly %d", got, MaxPartOutput)
	}
	if joined(parts) != text {
		t.Fatal("output lost or reordered between parts")
	}
	checkParts(t, parts)
}

func TestPartClosesAfterTenSeconds(t *testing.T) {
	b := NewBuilder(80, 24)
	b.Output(t0, []byte("$ "))
	b.Output(t0.Add(840*time.Millisecond), []byte("ls\r\n"))
	b.Tick(t0.Add(9 * time.Second))
	if len(b.Take()) != 0 {
		t.Fatal("part closed before ten seconds")
	}
	b.Tick(t0.Add(10 * time.Second))
	first := b.Take()
	if len(first) != 1 || len(first[0].Events) != 2 {
		t.Fatalf("after ten seconds: %+v", first)
	}
	if first[0].StartedAt != "2026-11-12T08:01:12.512000+00:00" || first[0].Events[1].Offset != 0.84 {
		t.Fatalf("start %s, offset %v", first[0].StartedAt, first[0].Events[1].Offset)
	}
	// Output later than ten seconds after the start of a part opens the next one, with offsets from its own start.
	b.Output(t0.Add(12*time.Second), []byte("a"))
	b.Output(t0.Add(25*time.Second), []byte("b"))
	b.Output(t0.Add(25500*time.Millisecond), []byte("c"))
	b.Flush(t0.Add(26 * time.Second))
	rest := b.Take()
	if len(rest) != 2 || rest[1].Events[1].Offset != 0.5 || rest[1].StartedAt != Stamp(t0.Add(25*time.Second)) {
		t.Fatalf("parts after the first: %+v", rest)
	}
	checkParts(t, append(first, rest...))
}

func TestOffsetsNeverGoBack(t *testing.T) {
	b := NewBuilder(80, 24)
	b.Output(t0, []byte("a"))
	b.Output(t0.Add(-time.Second), []byte("b")) // a clock that went back
	b.Output(t0.Add(1234567*time.Nanosecond), []byte("c"))
	b.Flush(t0.Add(time.Second))
	events := b.Take()[0].Events
	if events[1].Offset != 0 || events[2].Offset != 0.001235 {
		t.Fatalf("offsets %v %v", events[1].Offset, events[2].Offset)
	}
}

func TestUTF8SplitAcrossReads(t *testing.T) {
	text := "Привет, мир — 你好 🙂 ok\r\n"
	for cut := 1; cut < len(text); cut++ {
		b := NewBuilder(80, 24)
		b.Output(t0, []byte(text[:cut]))
		b.Output(t0.Add(time.Millisecond), []byte(text[cut:]))
		b.Flush(t0.Add(time.Second))
		parts := b.Take()
		for _, p := range parts {
			for _, e := range p.Events {
				if !utf8.ValidString(e.Data) || strings.ContainsRune(e.Data, utf8.RuneError) {
					t.Fatalf("cut at %d: event %q is broken", cut, e.Data)
				}
			}
		}
		if got := joined(parts); got != text {
			t.Fatalf("cut at %d: %q", cut, got)
		}
	}
}

func TestUTF8SplitAcrossPartBoundary(t *testing.T) {
	b := NewBuilder(80, 24)
	b.Output(t0, bytes.Repeat([]byte("x"), MaxPartOutput-1))
	b.Output(t0, []byte("ж"))     // two bytes; one byte of room left in the part
	b.Output(t0, []byte("я\xd0")) // and a character cut off at the end of a read
	b.Output(t0, []byte("\xb9"))
	b.Flush(t0.Add(time.Second))
	parts := b.Take()
	if len(parts) != 2 || parts[0].Output() != MaxPartOutput-1 {
		t.Fatalf("%d parts, first holds %d", len(parts), parts[0].Output())
	}
	if got := joined(parts); got != strings.Repeat("x", MaxPartOutput-1)+"жяй" {
		t.Fatalf("tail %q", got[len(got)-8:])
	}
	checkParts(t, parts)
}

func TestBytesThatAreNotUTF8(t *testing.T) {
	b := NewBuilder(80, 24)
	b.Output(t0, []byte("a\xff\xfeb"))
	b.Output(t0, []byte("c\xe2\x82")) // an unfinished character at the end of the session
	b.Flush(t0)
	if got := joined(b.Take()); got != "a�bc�" { // a run of bad bytes becomes one U+FFFD
		t.Fatalf("%q", got)
	}
}

func TestEscapedOutputStaysInsideOneMiB(t *testing.T) {
	// Escape sequences and control characters cost six bytes each in JSON: 256 KiB of them would be 1.5 MiB.
	b := NewBuilder(80, 24)
	noisy := bytes.Repeat([]byte("\x1b\x01<&\x07"), 64<<10)
	for i := 0; i < len(noisy); i += 32 << 10 {
		b.Output(t0, noisy[i:min(i+32<<10, len(noisy))])
	}
	b.Flush(t0)
	parts := b.Take()
	if len(parts) < 2 {
		t.Fatalf("%d parts", len(parts))
	}
	total := 0
	for i := range parts {
		parts[i].SessionID, parts[i].Seq = NewUUID(), 1<<30
		body, err := parts[i].Encode()
		if err != nil || len(body) > MaxBody {
			t.Fatalf("part %d: %d bytes, %v", i, len(body), err)
		}
		total += parts[i].Output()
	}
	if total != len(noisy) {
		t.Fatalf("%d bytes of %d", total, len(noisy))
	}
	checkParts(t, parts)
}

func TestResize(t *testing.T) {
	b := NewBuilder(120, 40)
	b.Resize(t0, 100, 30) // nothing recorded yet: the first part starts with the new size
	b.Output(t0.Add(time.Second), []byte("top\r\n"))
	b.Resize(t0.Add(13500*time.Millisecond), 160, 48)
	b.Output(t0.Add(13600*time.Millisecond), []byte("x"))
	b.Resize(t0.Add(14*time.Second), 160, 48) // the same size again: no event
	b.Flush(t0.Add(15 * time.Second))
	parts := b.Take()
	if len(parts) != 2 || parts[0].Width != 100 || parts[0].Height != 30 {
		t.Fatalf("%+v", parts)
	}
	// The resize came more than ten seconds after the first part started: the next part starts with the new size.
	if parts[1].Width != 160 || parts[1].Height != 48 || len(parts[1].Events) != 1 {
		t.Fatalf("second part %+v", parts[1])
	}
	b = NewBuilder(120, 40)
	b.Output(t0, []byte("x"))
	b.Resize(t0.Add(12500*time.Millisecond/10), 160, 48)
	b.Flush(t0.Add(2 * time.Second))
	p := b.Take()[0]
	if e := p.Events[1]; e.Code != CodeResize || e.Data != "160x48" || e.Offset != 1.25 || p.Width != 120 {
		t.Fatalf("%+v", p)
	}
	checkParts(t, parts)
}

func TestDiscardForgetsTheOpenPart(t *testing.T) {
	b := NewBuilder(80, 24)
	b.Output(t0, []byte("secret\xd0"))
	b.Discard()
	b.Output(t0.Add(time.Second), []byte("after"))
	b.Flush(t0.Add(2 * time.Second))
	if got := joined(b.Take()); got != "after" {
		t.Fatalf("%q", got)
	}
}

func TestEventJSON(t *testing.T) {
	p := Part{SessionID: "4c1f0000-0000-4000-8000-000000000000", Seq: 0, StartedAt: Stamp(t0), Width: 120, Height: 40,
		Events: []Event{{0, "o", "Last login: <today> & \"now\"\r\n"}, {0.84, "o", "a.ivanov@srv-db1:~$ "}, {12.5, "r", "160x48"}}}
	body, err := p.Encode()
	if err != nil {
		t.Fatal(err)
	}
	want := `{"session_id":"4c1f0000-0000-4000-8000-000000000000","seq":0,"started_at":"2026-11-12T08:01:12.512000+00:00",` +
		`"width":120,"height":40,"events":[[0,"o","Last login: <today> & \"now\"\r\n"],[0.84,"o","a.ivanov@srv-db1:~$ "],[12.5,"r","160x48"]]}`
	if string(body) != want {
		t.Fatalf("\n%s\n%s", body, want)
	}
	var back Part
	if err := json.Unmarshal(body, &back); err != nil || back.Events[2] != p.Events[2] || back.Events[0] != p.Events[0] {
		t.Fatalf("%v %+v", err, back)
	}
	if json.Unmarshal([]byte(`[1,"o"]`), &Event{}) == nil {
		t.Fatal("an event of two elements was accepted")
	}
}

func TestValidatePart(t *testing.T) {
	good := func() Part {
		return Part{StartedAt: Stamp(t0), Width: 80, Height: 24, Events: []Event{{0, "o", "x"}, {1, "r", "100x30"}}}
	}
	cases := map[string]func(p *Part){
		"keyboard input":       func(p *Part) { p.Events = append(p.Events, Event{2, "i", "password\r"}) },
		"unknown code":         func(p *Part) { p.Events[0].Code = "x" },
		"bad resize":           func(p *Part) { p.Events[1].Data = "100*30" },
		"offsets backwards":    func(p *Part) { p.Events[1].Offset = -1 },
		"beyond the span":      func(p *Part) { p.Events[1].Offset = 60 },
		"too much output":      func(p *Part) { p.Events[0].Data = strings.Repeat("y", MaxPartOutput+1) },
		"not UTF-8":            func(p *Part) { p.Events[0].Data = "\xff" },
		"no events":            func(p *Part) { p.Events = nil },
		"before the session":   func(p *Part) { p.StartedAt = Stamp(t0.Add(-11 * time.Minute)) },
		"in the future":        func(p *Part) { p.StartedAt = Stamp(t0.Add(2 * time.Hour)) },
		"no time zone":         func(p *Part) { p.StartedAt = "2026-11-12T08:01:12" },
		"impossible size":      func(p *Part) { p.Width = 0 },
		"empty output event":   func(p *Part) { p.Events[0].Data = "" },
		"resize without value": func(p *Part) { p.Events[1].Data = "" },
	}
	p := good()
	if err := ValidatePart(&p, t0, t0.Add(time.Hour)); err != nil {
		t.Fatalf("a good part refused: %v", err)
	}
	for name, spoil := range cases {
		p := good()
		spoil(&p)
		if ValidatePart(&p, t0, t0.Add(time.Hour)) == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}
