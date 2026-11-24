package recorder

import (
	"errors"
	"fmt"
	"regexp"
	"time"
	"unicode/utf8"
)

var sizeShape = regexp.MustCompile(`^[1-9][0-9]{0,4}x[1-9][0-9]{0,4}$`)

// ValidatePart checks a part the shell wrapper handed over before the daemon spools it. The wrapper runs as the
// logged-in user, so the daemon does not take its word: only output and resize events, offsets in order and inside
// the span of a part, UTF-8 text, the size limits of the protocol, and a start inside the session.
func ValidatePart(p *Part, sessionStart, now time.Time) error {
	if p.Width < 1 || p.Width > 10000 || p.Height < 1 || p.Height > 10000 {
		return errors.New("terminal size out of range")
	}
	started, err := ParseTime(p.StartedAt)
	if err != nil {
		return fmt.Errorf("started_at: %w", err)
	}
	// The same ten-minute allowance for the clock the server applies to frames.
	if started.Before(sessionStart.Add(-10*time.Minute)) || started.After(now.Add(time.Minute)) {
		return errors.New("started_at outside the session")
	}
	if len(p.Events) == 0 {
		return errors.New("a part without events")
	}
	output, last := 0, 0.0
	for _, e := range p.Events {
		if e.Offset < last || e.Offset > (MaxPartSpan+5*time.Second).Seconds() {
			return errors.New("event offsets out of order or beyond the span of a part")
		}
		last = e.Offset
		switch e.Code {
		case CodeOutput:
			if e.Data == "" || !utf8.ValidString(e.Data) {
				return errors.New("output event is empty or not UTF-8")
			}
			output += len(e.Data)
		case CodeResize:
			if !sizeShape.MatchString(e.Data) {
				return errors.New("resize event is not COLSxROWS")
			}
		default:
			// Keyboard input ("i") in particular is never accepted.
			return fmt.Errorf("event code %q is not recorded", e.Code)
		}
	}
	if output > MaxPartOutput {
		return errors.New("part holds more than 256 KiB of output")
	}
	body, err := p.Encode()
	if err != nil {
		return err
	}
	if len(body)+128 > MaxBody { // room for the session and the number the daemon adds
		return errors.New("part exceeds 1 MiB")
	}
	return nil
}
