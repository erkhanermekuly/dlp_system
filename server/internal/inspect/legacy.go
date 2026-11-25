package inspect

import (
	"bytes"
	"encoding/binary"
	"math"
	"strconv"
	"strings"
)

// The older formats of Word, Excel and PowerPoint (.doc, .xls, .ppt, and an Outlook message, .msg) are containers
// of sectors with the text somewhere inside, in formats of their own. They are still what an accounting program
// exports and what old templates are kept in, so a file of this kind is not passed as «a format nobody reads»
// (decision of the owner of 25.11.2026: «любой файл с ИИН не должен пройти»).
//
// The text is taken out the way the program «strings» takes it: runs of characters in the two encodings these files
// use — two bytes a character (UTF-16: every text with Cyrillic or Kazakh letters) and one byte a character (a text
// of Latin letters and digits alone, which these formats store packed) — wherever they lie. The numbers of an Excel
// sheet are no characters at all: a cell with a number is a record with eight bytes of floating point, so the whole
// numbers of the sheet are read from those records. The structure of the document is not followed, which costs the
// order of some fragments and gains every file that a program of twenty years ago wrote.

// The shortest run of characters taken for text, and the record of a number in a sheet of Excel (BIFF NUMBER:
// identifier 0x0203, 14 bytes: row, column, format, the number).
const shortestRun = 4

var numberRecord = []byte{0x03, 0x02, 0x0e, 0x00}

// wideText tells a UTF-16 unit that stands in a text of these files: Latin and Cyrillic (the Kazakh letters among
// them), digits, the usual signs. The marks Word puts between cells, lines and pages are text too — they are read
// as line ends.
func wideText(unit uint16) (rune, bool) {
	switch {
	case unit == 0x07, unit == 0x0b, unit == 0x0c, unit == 0x0d, unit == 0x0a:
		return '\n', true
	case unit == 0x09, unit >= 0x20 && unit <= 0x7e:
		return rune(unit), true
	case unit == 0xa0, unit == 0xab, unit == 0xbb, unit == 0xa7, unit == 0xb0:
		return rune(unit), true
	case unit >= 0x0400 && unit <= 0x04ff:
		return rune(unit), true
	case unit >= 0x2010 && unit <= 0x2026, unit == 0x2116:
		return rune(unit), true
	}
	return 0, false
}

// narrowText tells a byte that stands in a text of one byte a character: Latin letters, digits, the usual signs.
// (Cyrillic is not stored this way by the formats since 1997, and half of all bytes of a picture would pass for
// Cyrillic letters.)
func narrowText(b byte) bool {
	return b == 0x09 || b == 0x0a || b == 0x0d || (b >= 0x20 && b <= 0x7e)
}

// legacyText takes the text out of a file of the older formats of Office: at most `limit` characters.
func legacyText(data []byte, limit int) string {
	var out strings.Builder
	runes := 0
	add := func(run []rune) {
		// A run of signs alone is no text: the fill of a table, a line of a frame.
		letters := 0
		for _, r := range run {
			if r > ' ' && r != '-' && r != '_' && r != '.' && r != '=' && r != '*' {
				letters++
			}
		}
		if letters < shortestRun || runes >= limit {
			return
		}
		runes += len(run) + 1
		out.WriteString(string(run))
		out.WriteByte('\n')
	}
	// Two bytes a character, at both alignments: a stream of a container begins where its sector does, and a piece
	// of a text where the program put it.
	for shift := 0; shift < 2; shift++ {
		var run []rune
		for at := shift; at+1 < len(data); at += 2 {
			if r, ok := wideText(binary.LittleEndian.Uint16(data[at:])); ok {
				run = append(run, r)
				continue
			}
			if len(run) >= shortestRun {
				add(run)
			}
			run = run[:0]
		}
		if len(run) >= shortestRun {
			add(run)
		}
	}
	// One byte a character: a longer run is asked for, because bytes that are no text pass for Latin signs easily.
	for at := 0; at < len(data); {
		if !narrowText(data[at]) {
			at++
			continue
		}
		start := at
		for at < len(data) && narrowText(data[at]) {
			at++
		}
		if at-start >= 2*shortestRun {
			add([]rune(string(data[start:at])))
		}
	}
	// The whole numbers of an Excel sheet: an ИИН or an account typed into a cell is a number, not a text.
	for at := 0; runes < limit; {
		found := bytes.Index(data[at:], numberRecord)
		if found < 0 || at+found+18 > len(data) {
			break
		}
		at += found + len(numberRecord)
		value := math.Float64frombits(binary.LittleEndian.Uint64(data[at+6:]))
		if value >= 1e8 && value < 1e16 && value == math.Trunc(value) {
			text := strconv.FormatFloat(value, 'f', 0, 64)
			runes += len(text) + 1
			out.WriteString(text)
			out.WriteByte('\n')
		}
	}
	return out.String()
}

// carvedPictures finds the pictures kept inside a file of the older formats — a photo of a document pasted into a
// letter: JPEG and PNG lie there byte for byte, and each tells where it ends.
func carvedPictures(data []byte, most int) [][]byte {
	var out [][]byte
	for at := 0; at+8 < len(data) && len(out) < most; at++ {
		end := 0
		switch {
		case data[at] == 0xff && data[at+1] == 0xd8 && data[at+2] == 0xff:
			end = jpegEnd(data, at)
		case data[at] == 0x89 && bytes.HasPrefix(data[at:], []byte{0x89, 'P', 'N', 'G', 0x0d, 0x0a, 0x1a, 0x0a}):
			end = pngEnd(data, at)
		}
		if end > at {
			out = append(out, data[at:end])
			at = end - 1
		}
	}
	return out
}

// jpegEnd follows the segments of a JPEG that begins at `start` to its end; 0 when it is none. The segments are
// stepped over by their lengths, so a small picture kept inside (the preview a camera adds) does not end the large
// one.
func jpegEnd(data []byte, start int) int {
	at := start + 2
	for at+4 <= len(data) {
		if data[at] != 0xff {
			return 0
		}
		marker := data[at+1]
		switch {
		case marker == 0xff:
			at++
			continue
		case marker == 0xd9:
			return at + 2
		case marker == 0x01 || (marker >= 0xd0 && marker <= 0xd7):
			at += 2
			continue
		}
		length := int(binary.BigEndian.Uint16(data[at+2:]))
		if length < 2 {
			return 0
		}
		at += 2 + length
		if marker != 0xda {
			continue
		}
		// The picture itself: up to a marker that is neither a stuffed byte nor a restart.
		for at+1 < len(data) {
			if data[at] == 0xff && data[at+1] != 0x00 && !(data[at+1] >= 0xd0 && data[at+1] <= 0xd7) {
				break
			}
			at++
		}
	}
	return 0
}

// pngEnd follows the chunks of a PNG that begins at `start` to the chunk that ends it; 0 when it is none.
func pngEnd(data []byte, start int) int {
	at := start + 8
	for at+12 <= len(data) {
		length := int(binary.BigEndian.Uint32(data[at:]))
		if length < 0 || length > len(data) || at+12+length > len(data) {
			return 0
		}
		kind := string(data[at+4 : at+8])
		at += 12 + length
		if kind == "IEND" {
			return at
		}
	}
	return 0
}

// readLegacyOffice reads a file of the older formats of Office: its text, and the pictures kept inside it.
func (r *reader) readLegacyOffice(data []byte) {
	text := legacyText(data, maxDocumentRunes)
	var pages []page
	for _, picture := range carvedPictures(data, maxPictures+1) {
		if width, height, known := pictureSize(picture); known && !worthReading(width, height) {
			continue
		}
		pages = append(pages, as(picture))
	}
	if read := r.readPages(pages); read != "" {
		text += "\n" + read + "\n"
	}
	if strings.TrimSpace(text) == "" && len(pages) == 0 {
		r.unsupported++
		return
	}
	r.addText(text)
	r.documents++
}
