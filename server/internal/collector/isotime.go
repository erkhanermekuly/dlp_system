package collector

import (
	"fmt"
	"strings"
	"time"
	"unicode/utf8"
)

// number reads exactly count decimal digits of text starting at position from.
func number(text string, from, count int) (int, bool) {
	if from+count > len(text) {
		return 0, false
	}
	value := 0
	for _, digit := range []byte(text[from : from+count]) {
		if digit < '0' || digit > '9' {
			return 0, false
		}
		value = value*10 + int(digit-'0')
	}
	return value, true
}

// clock reads HH[:MM[:SS[.ffffff]]] or the same without colons: hours, minutes, seconds, microseconds.
// trailing reports a character left over at the end, which is tolerated only in front of a time zone.
func clock(text string) (parts [4]int, trailing, ok bool) {
	position, colons := 0, false
	for i := 0; i < 3; i++ {
		if parts[i], ok = number(text, position, 2); !ok {
			return parts, false, false
		}
		if position += 2; position >= len(text) {
			return parts, false, true
		}
		mark := text[position]
		position++
		if i == 0 {
			colons = mark == ':'
		}
		if position >= len(text) {
			return parts, true, true
		}
		if colons && mark == ':' {
			if i == 2 {
				return parts, false, false
			}
			continue
		}
		if mark == '.' || mark == ',' {
			if i < 2 {
				return parts, false, false // a fraction of hours or minutes
			}
			break
		}
		if colons {
			return parts, false, false
		}
		position-- // no separators: the character belongs to the next field
	}
	// The fraction: up to six digits count, further ones are dropped.
	digits := min(len(text)-position, 6)
	if parts[3], ok = number(text, position, digits); !ok {
		return parts, false, false
	}
	for scale := digits; scale < 6; scale++ {
		parts[3] *= 10
	}
	for position += digits; position < len(text) && text[position] >= '0' && text[position] <= '9'; position++ {
	}
	return parts, position < len(text), true
}

// parseISO reads an ISO 8601 moment in the forms the collector of release 0.5.0 accepted: a calendar
// date (2026-11-10 or 20261110), any one separator character, a time and an optional zone (Z, +05, +0500,
// +05:00). zoned is false when the text names no zone; the moment is then meaningless to the caller.
func parseISO(text string) (moment time.Time, zoned bool, err error) {
	invalid := fmt.Errorf("Invalid isoformat string: %q", text)
	var year, month, day, size int
	var okYear, okMonth, okDay bool
	if len(text) > 4 && text[4] == '-' {
		if size = 10; len(text) < size || text[7] != '-' {
			return moment, false, invalid
		}
		year, okYear = number(text, 0, 4)
		month, okMonth = number(text, 5, 2)
		day, okDay = number(text, 8, 2)
	} else {
		size = 8
		year, okYear = number(text, 0, 4)
		month, okMonth = number(text, 4, 2)
		day, okDay = number(text, 6, 2)
	}
	if !okYear || !okMonth || !okDay || year < 1 || month < 1 || month > 12 || day < 1 {
		return moment, false, invalid
	}
	date := time.Date(year, time.Month(month), day, 0, 0, 0, 0, time.UTC)
	if date.Day() != day {
		return moment, false, invalid // the month has fewer days
	}
	if len(text) == size {
		return date, false, nil
	}
	_, width := utf8.DecodeRuneInString(text[size:])
	rest := text[size+width:]
	if rest == "" {
		return moment, false, invalid
	}
	zone := strings.IndexAny(rest, "Z+-")
	if zone < 0 {
		zone = len(rest)
	}
	parts, trailing, ok := clock(rest[:zone])
	if !ok || (trailing && zone == len(rest)) || parts[1] > 59 || parts[2] > 59 {
		return moment, false, invalid
	}
	// 24:00 is the midnight that ends the day.
	if parts[0] > 24 || (parts[0] == 24 && parts[1]+parts[2]+parts[3] != 0) {
		return moment, false, invalid
	}
	moment = date.Add(time.Duration(parts[0])*time.Hour + time.Duration(parts[1])*time.Minute + time.Duration(parts[2])*time.Second + time.Duration(parts[3])*time.Microsecond)
	if zone == len(rest) {
		return moment, false, nil
	}
	if rest[zone] == 'Z' {
		if zone+1 != len(rest) {
			return moment, false, invalid
		}
		return moment, true, nil
	}
	shift, trailing, ok := clock(rest[zone+1:])
	if !ok || trailing {
		return moment, false, invalid
	}
	offset := time.Duration(shift[0])*time.Hour + time.Duration(shift[1])*time.Minute + time.Duration(shift[2])*time.Second + time.Duration(shift[3])*time.Microsecond
	if offset >= 24*time.Hour {
		return moment, false, invalid
	}
	if rest[zone] == '-' {
		offset = -offset
	}
	moment = moment.Add(-offset)
	if moment.Year() < 1 || moment.Year() > 9999 {
		return moment, false, invalid
	}
	return moment, true, nil
}
