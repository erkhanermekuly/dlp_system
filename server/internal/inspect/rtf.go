package inspect

import (
	"strconv"
	"strings"

	"golang.org/x/text/encoding/charmap"
)

// Groups of an RTF document that hold no words of its body: fonts, styles, pictures, embedded objects and the like.
// Headers and footers are read: they carry the grif of a document.
var rtfSkipped = map[string]bool{
	"fonttbl": true, "colortbl": true, "stylesheet": true, "info": true, "pict": true, "object": true, "objdata": true,
	"themedata": true, "colorschememapping": true, "datastore": true, "latentstyles": true, "listtable": true,
	"listoverridetable": true, "rsidtbl": true, "generator": true, "xmlnstbl": true, "mmathPr": true, "filetbl": true,
	"revtbl": true, "fldinst": true, "pgdsctbl": true, "operator": true, "nonshppict": true,
}

// codePage gives the decoder of a Windows code page named by \ansicpg; 1252 for the rest.
func codePage(number int) *charmap.Charmap {
	switch number {
	case 1251:
		return charmap.Windows1251
	case 1250:
		return charmap.Windows1250
	case 1253:
		return charmap.Windows1253
	case 1254:
		return charmap.Windows1254
	case 1257:
		return charmap.Windows1257
	case 866:
		return charmap.CodePage866
	}
	return charmap.Windows1252
}

// RTFText is the text of an RTF document: the words of its body, \u letters and \'hh bytes in its code page.
// The same reading as the Rtf class of the agent.
func RTFText(data []byte, limit int) string {
	type state struct {
		skip bool
		uc   int
	}
	var out strings.Builder
	var groups []state
	skip, uc, pending := false, 1, 0
	page := charmap.Windows1252
	var bytesOf []byte
	flush := func() {
		if len(bytesOf) == 0 {
			return
		}
		if !skip {
			if decoded, err := page.NewDecoder().Bytes(bytesOf); err == nil {
				out.Write(decoded)
			}
		}
		bytesOf = bytesOf[:0]
	}
	emit := func(c rune) {
		flush()
		if pending > 0 {
			pending--
			return
		}
		if !skip {
			out.WriteRune(c)
		}
	}
	isLetter := func(b byte) bool { return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') }
	isDigit := func(b byte) bool { return b >= '0' && b <= '9' }
	for i := 0; i < len(data) && out.Len() < 4*limit; {
		c := data[i]
		switch {
		case c == '{':
			flush()
			groups = append(groups, state{skip, uc})
			i++
			continue
		case c == '}':
			flush()
			if len(groups) > 0 {
				last := groups[len(groups)-1]
				groups = groups[:len(groups)-1]
				skip, uc = last.skip, last.uc
			}
			pending = 0
			i++
			continue
		case c == '\r' || c == '\n':
			i++
			continue
		case c != '\\':
			if pending > 0 {
				pending--
			} else if c < 0x80 {
				emit(rune(c))
			} else if !skip {
				bytesOf = append(bytesOf, c)
			}
			i++
			continue
		}
		i++
		if i >= len(data) {
			break
		}
		n := data[i]
		switch {
		case n == '\\' || n == '{' || n == '}':
			emit(rune(n))
			i++
			continue
		case n == '\'':
			if i+2 < len(data) {
				if value, err := strconv.ParseUint(string(data[i+1:i+3]), 16, 8); err == nil {
					if pending > 0 {
						pending--
					} else if !skip {
						bytesOf = append(bytesOf, byte(value))
					}
				}
			}
			i += 3
			continue
		case n == '*':
			skip = true
			i++
			continue
		case n == '~':
			emit(' ')
			i++
			continue
		case n == '_':
			emit('-')
			i++
			continue
		case n == '-':
			i++
			continue
		case n == '\r' || n == '\n':
			emit('\n')
			i++
			continue
		case !isLetter(n):
			i++
			continue
		}
		start := i
		for i < len(data) && isLetter(data[i]) {
			i++
		}
		word := string(data[start:i])
		parameter, has := 0, false
		if i < len(data) && (data[i] == '-' || isDigit(data[i])) {
			numberStart := i
			i++
			for i < len(data) && isDigit(data[i]) {
				i++
			}
			if value, err := strconv.Atoi(string(data[numberStart:i])); err == nil {
				parameter, has = value, true
			}
		}
		if i < len(data) && data[i] == ' ' {
			i++
		}
		switch {
		case word == "par" || word == "line" || word == "row" || word == "sect" || word == "page":
			emit('\n')
		case word == "tab" || word == "cell":
			emit('\t')
		case word == "u" && has:
			code := parameter
			if code < 0 {
				code += 65536
			}
			flush()
			if !skip {
				out.WriteRune(rune(code))
			}
			pending = uc
		case word == "uc" && has:
			uc = max(parameter, 0)
		case word == "ansicpg" && has:
			flush()
			page = codePage(parameter)
		case word == "bin" && has:
			i += max(parameter, 0)
		case rtfSkipped[word]:
			skip = true
		}
	}
	flush()
	return out.String()
}
