package mailgate

import (
	"strings"

	"universitydlp/internal/core"
)

// An ИИН by its shape (decision of the owner of 16.11.2026, after a letter with an ИИН whose last digit was changed
// went out): twelve digits with a date of birth (YYMMDD) and the digit of century and sex count as an ИИН in a letter
// whatever their control digit — the control digit is computed from the other eleven, so a changed one hides nothing.
// The same rule the rspamd module keeps for the time the DLP server does not answer (deploy/mail/rspamd/dlp.lua).
// A БИН never has this shape: its day field (40–63) is no day of a month.

func digitsOf(candidate string) ([]int, bool) {
	if len(candidate) != 12 {
		return nil, false
	}
	digits := make([]int, 12)
	same := true
	for i := 0; i < 12; i++ {
		c := candidate[i]
		if c < '0' || c > '9' {
			return nil, false
		}
		digits[i] = int(c - '0')
		same = same && digits[i] == digits[0]
	}
	return digits, !same
}

func iinShaped(candidate string) bool {
	digits, ok := digitsOf(candidate)
	if !ok {
		return false
	}
	month, day := digits[2]*10+digits[3], digits[4]*10+digits[5]
	return month >= 1 && month <= 12 && day >= 1 && day <= 31 && digits[6] <= 6
}

func isDigit(c byte) bool { return c >= '0' && c <= '9' }

// iinsByShape lists, each once, the twelve-digit numbers of a text that are an ИИН or have its shape: written together
// (060613555221) or as a whole number in groups split by single spaces or dashes (060613 555221, 0606-1355-5221). Only
// the whole grouped number counts, never a part of a longer one: the first twelve digits of a card are no ИИН.
func iinsByShape(text string) []string {
	seen := map[string]bool{}
	var out []string
	consider := func(candidate string) {
		if len(candidate) != 12 || seen[candidate] {
			return
		}
		seen[candidate] = true
		if core.ValidBIN(candidate) && !core.ValidIIN(candidate) {
			return
		}
		if core.ValidIIN(candidate) || iinShaped(candidate) {
			out = append(out, candidate)
		}
	}
	for i, n := 0, len(text); i < n; {
		if !isDigit(text[i]) || i > 0 && isDigit(text[i-1]) {
			i++
			continue
		}
		var groups []string
		var current strings.Builder
		j := i
		for j < n {
			c := text[j]
			if isDigit(c) {
				current.WriteByte(c)
				j++
			} else if (c == ' ' || c == '-') && current.Len() > 0 && j+1 < n && isDigit(text[j+1]) {
				groups = append(groups, current.String())
				current.Reset()
				j++
			} else {
				break
			}
		}
		if current.Len() > 0 {
			groups = append(groups, current.String())
		}
		for _, group := range groups {
			consider(group)
		}
		if whole := strings.Join(groups, ""); len(groups) > 1 && len(whole) == 12 {
			consider(whole)
		}
		if j > i {
			i = j
		} else {
			i++
		}
	}
	return out
}

// withShapedIINs counts the ИИН of a text by their shape among the findings of the detectors: the count of «kz_iin» is
// at least the number of distinct numbers of that shape.
func withShapedIINs(findings []any, text string) []any {
	shaped := len(iinsByShape(text))
	if shaped == 0 {
		return findings
	}
	for i, item := range findings {
		entry, ok := item.(core.M)
		if !ok || entry["id"] != "kz_iin" {
			continue
		}
		if count, _ := entry["count"].(float64); count < float64(shaped) {
			findings[i] = core.M{"id": "kz_iin", "count": float64(shaped), "by_shape": true}
		}
		return findings
	}
	return append(findings, core.M{"id": "kz_iin", "count": float64(shaped), "by_shape": true})
}
