package recorder

import (
	"bytes"
	"unicode/utf8"
)

// IsBinary tells whether a piece of output is data rather than text: it holds NUL bytes, or more than a few bytes that
// are not UTF-8. A piece may end in the middle of a character, which is not counted against it.
func IsBinary(data []byte) bool {
	if bytes.IndexByte(data, 0) >= 0 {
		return true
	}
	bad := 0
	for i := 0; i < len(data); {
		r, size := utf8.DecodeRune(data[i:])
		if r == utf8.RuneError && size == 1 {
			if len(data)-i < utf8.UTFMax && !utf8.FullRune(data[i:]) {
				break // a character cut at the end of the piece
			}
			bad++
		}
		i += size
	}
	return bad > 8 || (len(data) > 0 && bad*20 > len(data))
}

// CRLF turns the bare line feeds of output written to a pipe into CR LF, as a terminal would show them, so that
// the replay lines up.
func CRLF(data []byte) []byte {
	if bytes.IndexByte(data, '\n') < 0 {
		return data
	}
	out := make([]byte, 0, len(data)+bytes.Count(data, []byte{'\n'}))
	for i, b := range data {
		if b == '\n' && (i == 0 || data[i-1] != '\r') {
			out = append(out, '\r')
		}
		out = append(out, b)
	}
	return out
}
