package core

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"regexp"
	"sort"
	"strings"
	"unicode"
)

// Reference documents and exports of exact data (ТЗ 2.1, CI-06 and CI-07). Neither keeps a word of what it was made
// from: a reference document is the set of hashes of its shingles (runs of words), an export of exact data is the
// set of keyed hashes of its values, made in the browser of the officer. The same reckoning is done by the Windows
// agent (agent-windows/ContentSets.cs); the self-tests of both check the same numbers.

// ShingleWords is the number of words in a shingle.
const ShingleWords = 6

// ShingleSample keeps one shingle hash in this many: the sample is what is stored and compared.
const ShingleSample = 4

// MaxShingles bounds the hashes kept of one reference document.
const MaxShingles = 50000

// FingerprintPrefix and EDMPrefix name the counts of a reference document (percent of it found) and of an export of
// exact data (rows of it found) among the classifications of an event.
const (
	FingerprintPrefix = "fingerprint:"
	EDMPrefix         = "edm:"
)

// Words splits a text into lower-case words of letters and digits; «ё» is written «е».
func Words(text string) []string {
	text = strings.ReplaceAll(strings.ToLower(text), "ё", "е")
	return strings.FieldsFunc(text, func(r rune) bool { return !unicode.IsLetter(r) && !unicode.IsDigit(r) })
}

func hash64(data []byte) uint64 {
	sum := sha256.Sum256(data)
	return binary.BigEndian.Uint64(sum[:8])
}

// Shingles gives the sampled hashes of the shingles of a text, each once, in ascending order.
func Shingles(text string) []uint64 {
	words := Words(text)
	seen := map[uint64]bool{}
	for i := 0; i+ShingleWords <= len(words); i++ {
		h := hash64([]byte(strings.Join(words[i:i+ShingleWords], " ")))
		if h%ShingleSample == 0 {
			seen[h] = true
		}
	}
	out := make([]uint64, 0, len(seen))
	for h := range seen {
		out = append(out, h)
	}
	sort.Slice(out, func(i, j int) bool { return out[i] < out[j] })
	if len(out) > MaxShingles {
		out = out[:MaxShingles]
	}
	return out
}

// Share is the part of the reference (0…100, whole percent rounded down) whose sampled shingles are found in the text.
func Share(reference []uint64, found map[uint64]bool) int {
	if len(reference) == 0 {
		return 0
	}
	hits := 0
	for _, h := range reference {
		if found[h] {
			hits++
		}
	}
	return hits * 100 / len(reference)
}

// ---- exact data ----

// EDMTypes are the kinds of a column of an export; each kind is normalised its own way.
var EDMTypes = []string{"iin", "phone", "email", "number", "text"}

var nonDigits = regexp.MustCompile(`[^0-9]`)

// EDMNormalize gives the form of a value that is hashed, or "" when the value is not of the kind.
func EDMNormalize(kind, value string) string {
	switch kind {
	case "iin":
		digits := nonDigits.ReplaceAllString(value, "")
		if len(digits) != 12 {
			return ""
		}
		return digits
	case "phone":
		digits := nonDigits.ReplaceAllString(value, "")
		if len(digits) < 10 {
			return ""
		}
		return digits[len(digits)-10:]
	case "number":
		digits := nonDigits.ReplaceAllString(value, "")
		if len(digits) < 4 || len(digits) > 20 {
			return ""
		}
		return digits
	case "email":
		value = strings.ToLower(strings.TrimSpace(value))
		if !strings.Contains(value, "@") {
			return ""
		}
		return value
	case "text":
		words := Words(value)
		if len(words) == 0 || len(words) > 3 {
			return ""
		}
		return strings.Join(words, " ")
	}
	return ""
}

// EDMHash is the keyed hash of a normalised value of a kind: HMAC-SHA-256 with the key of the installation, first 8 bytes.
func EDMHash(key []byte, kind, normalized string) uint64 {
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte(kind + ":" + normalized))
	return binary.BigEndian.Uint64(mac.Sum(nil)[:8])
}

var (
	edmEmail  = regexp.MustCompile(`[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}`)
	edmDigits = regexp.MustCompile(`[0-9][0-9 ()+-]{2,24}[0-9]`)
)

// EDMCandidates are the keyed hashes of everything in a text that could be a value of an export: runs of 12 digits,
// phone numbers, numbers, e-mail addresses, and every word, pair and triple of words.
func EDMCandidates(key []byte, text string) map[uint64]bool {
	out := map[uint64]bool{}
	add := func(kind, value string) {
		if normalized := EDMNormalize(kind, value); normalized != "" {
			out[EDMHash(key, kind, normalized)] = true
		}
	}
	for _, run := range strings.FieldsFunc(text, func(r rune) bool { return r < '0' || r > '9' }) {
		add("number", run)
		if len(run) == 12 {
			add("iin", run)
		}
	}
	for _, match := range edmDigits.FindAllString(text, -1) {
		add("phone", match)
		add("number", match)
	}
	for _, match := range edmEmail.FindAllString(text, -1) {
		add("email", match)
	}
	words := Words(text)
	for i := range words {
		for n := 1; n <= 3 && i+n <= len(words); n++ {
			out[EDMHash(key, "text", strings.Join(words[i:i+n], " "))] = true
		}
	}
	return out
}

// ---- stored sets ----

// ContentSet is a reference document (kind fingerprint) or an export of exact data (kind edm).
type ContentSet struct {
	ID          string `db:"id"`
	Kind        string `db:"kind"`
	Name        string `db:"name"`
	Description string `db:"description"`
	Settings    JSON   `db:"settings"`
	Data        string `db:"data"`
	Items       int64  `db:"items"`
	Status      string `db:"status"`
	CreatedBy   string `db:"created_by"`
	CreatedAt   string `db:"created_at"`
	UpdatedAt   string `db:"updated_at"`
}

// EDMColumn is a column of an export: its name and kind.
type EDMColumn struct {
	Name string `json:"name"`
	Type string `json:"type"`
}

// EDMSettings: the columns of an export and how many values of one row must be found together.
type EDMSettings struct {
	Columns       []EDMColumn `json:"columns"`
	MinimumFields int         `json:"minimum_fields"`
}

// PackHashes writes hashes as base64 of 8-byte big-endian numbers.
func PackHashes(hashes []uint64) string {
	buffer := make([]byte, 8*len(hashes))
	for i, h := range hashes {
		binary.BigEndian.PutUint64(buffer[8*i:], h)
	}
	return base64.StdEncoding.EncodeToString(buffer)
}

// UnpackHashes reads what PackHashes wrote.
func UnpackHashes(text string) ([]uint64, error) {
	buffer, err := base64.StdEncoding.DecodeString(text)
	if err != nil || len(buffer)%8 != 0 {
		return nil, errors.New("неверный набор хешей")
	}
	out := make([]uint64, len(buffer)/8)
	for i := range out {
		out[i] = binary.BigEndian.Uint64(buffer[8*i:])
	}
	return out, nil
}

// EDMKey is the key of the keyed hashes of exact data, made once per installation.
func EDMKey(t *Tx) ([]byte, error) {
	raw, found, err := GetSetting(t, "edm_key")
	if err != nil {
		return nil, err
	}
	var stored string
	if found {
		_ = raw.Decode(&stored)
	}
	if key, err := base64.StdEncoding.DecodeString(stored); err == nil && len(key) == 32 {
		return key, nil
	}
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		return nil, err
	}
	if err := PutSetting(t, "edm_key", base64.StdEncoding.EncodeToString(key)); err != nil {
		return nil, err
	}
	return key, nil
}

// ActiveContentSet is a set ready for matching.
type ActiveContentSet struct {
	ID            string
	Kind          string
	Name          string
	Hashes        []uint64 // fingerprint: the sampled shingles; edm: rows × columns, 0 for an empty cell
	Columns       int
	MinimumFields int
}

// LoadContentSets reads the active sets with the given ids (all active ones when ids is nil).
func LoadContentSets(t *Tx, ids []string) ([]ActiveContentSet, error) {
	rows, err := Select[ContentSet](t, "SELECT * FROM content_sets WHERE status='active' ORDER BY created_at")
	if err != nil {
		return nil, err
	}
	wanted := map[string]bool{}
	for _, id := range ids {
		wanted[id] = true
	}
	out := []ActiveContentSet{}
	for _, row := range rows {
		if ids != nil && !wanted[row.ID] {
			continue
		}
		hashes, err := UnpackHashes(row.Data)
		if err != nil {
			continue
		}
		set := ActiveContentSet{ID: row.ID, Kind: row.Kind, Name: row.Name, Hashes: hashes}
		if row.Kind == "edm" {
			var settings EDMSettings
			_ = row.Settings.Decode(&settings)
			set.Columns, set.MinimumFields = len(settings.Columns), settings.MinimumFields
			if set.Columns == 0 {
				continue
			}
		}
		out = append(out, set)
	}
	return out, nil
}

// MatchContentSets counts what of the sets a text holds: the percent of each reference document and the rows of
// each export found, as classification items ("fingerprint:<id>", "edm:<id>"); sets not found are left out.
func MatchContentSets(text string, key []byte, sets []ActiveContentSet) []M {
	out := []M{}
	if strings.TrimSpace(text) == "" || len(sets) == 0 {
		return out
	}
	var shingles map[uint64]bool
	var candidates map[uint64]bool
	for _, set := range sets {
		switch set.Kind {
		case "fingerprint":
			if shingles == nil {
				shingles = map[uint64]bool{}
				for _, h := range Shingles(text) {
					shingles[h] = true
				}
			}
			if share := Share(set.Hashes, shingles); share > 0 {
				out = append(out, M{"id": FingerprintPrefix + set.ID, "count": float64(share)})
			}
		case "edm":
			if candidates == nil {
				candidates = EDMCandidates(key, text)
			}
			if rows := EDMRows(set, candidates); rows > 0 {
				out = append(out, M{"id": EDMPrefix + set.ID, "count": float64(rows)})
			}
		}
	}
	return out
}

// EDMRows counts the rows of an export of which at least MinimumFields values are among the candidates.
func EDMRows(set ActiveContentSet, candidates map[uint64]bool) int {
	need := max(1, min(set.MinimumFields, set.Columns))
	rows := 0
	for start := 0; start+set.Columns <= len(set.Hashes); start += set.Columns {
		found := 0
		for _, h := range set.Hashes[start : start+set.Columns] {
			if h != 0 && candidates[h] {
				found++
			}
		}
		if found >= need {
			rows++
		}
	}
	return rows
}

// ReferencedContentSets lists the ids of sets the given policies name.
func ReferencedContentSets(policies []PolicyConfig) []string {
	ids := []string{}
	seen := map[string]bool{}
	for _, config := range policies {
		if (config.Condition == "fingerprint" || config.Condition == "edm") && config.Value != "" && !seen[config.Value] {
			seen[config.Value] = true
			ids = append(ids, config.Value)
		}
	}
	return ids
}

// ContentSetsVersion names the state of the sets an agent holds: it changes when one of them changes.
func ContentSetsVersion(t *Tx, ids []string) (string, error) {
	if len(ids) == 0 {
		return "", nil
	}
	rows, err := Select[ContentSet](t, "SELECT id, kind, name, description, settings, '' AS data, items, status, created_by, created_at, updated_at FROM content_sets")
	if err != nil {
		return "", err
	}
	wanted := map[string]bool{}
	for _, id := range ids {
		wanted[id] = true
	}
	parts := []string{}
	for _, row := range rows {
		if wanted[row.ID] {
			parts = append(parts, row.ID+"@"+row.Status+"@"+row.UpdatedAt)
		}
	}
	sort.Strings(parts)
	sum := sha256.Sum256([]byte(strings.Join(parts, ";")))
	return base64.RawURLEncoding.EncodeToString(sum[:12]), nil
}

// CheckContentSetReference refuses a rule on a reference document or an export that does not exist, is archived, or
// is of the other kind.
func CheckContentSetReference(t *Tx, config *PolicyConfig) error {
	if config.Condition != "fingerprint" && config.Condition != "edm" {
		return nil
	}
	set, err := Get[ContentSet](t, "SELECT * FROM content_sets WHERE id=?", strings.TrimSpace(config.Value))
	if err != nil {
		return err
	}
	if set == nil || set.Status != "active" || set.Kind != config.Condition {
		if config.Condition == "fingerprint" {
			return Invalid("value", "Эталонный документ не найден или снят с учёта")
		}
		return Invalid("value", "Выгрузка не найдена или снята с учёта")
	}
	config.Value = set.ID
	return nil
}
