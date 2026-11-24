package mailgate

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"html"
	"io"
	"mime"
	"mime/multipart"
	"mime/quotedprintable"
	"net/mail"
	"regexp"
	"strings"
	"unicode/utf8"

	"golang.org/x/text/encoding/htmlindex"
	"golang.org/x/text/transform"

	"universitydlp/internal/cryptomod"
)

// The limits of reading one letter. A letter is read whole up to MaxLetterBytes; its text is searched up to
// maxTextBytes (the detectors read the first hundred thousand characters of any text); at most maxAttachments files
// of it are read, each up to the limit of the reader of documents.
const (
	MaxLetterBytes = 60 << 20
	maxTextBytes   = 400 << 10
	maxAttachments = 50
	maxParts       = 500
	maxDepth       = 10
)

// Attachment is a file of a letter: an attachment, a picture inside the text, a letter forwarded as a file.
type Attachment struct {
	Name        string
	ContentType string
	Data        []byte
	Inline      bool
}

// Letter is what the DLP server reads of a letter.
type Letter struct {
	From       string // the address in «From»
	Subject    string // decoded
	MessageID  string // the value of «Message-ID», without the angle brackets
	Text       string // the text of every text part (HTML as text), bounded
	TextCut    bool   // the text is longer than was read
	Files      []Attachment
	FilesCut   bool // more files than are read, or parts that could not be told apart
	Recipients []string
	Size       int
	SHA256     string
	Problems   []string // parts that could not be read: «damaged» when the structure of the letter is broken
}

var wordDecoder = &mime.WordDecoder{CharsetReader: charsetReader}

// charsetReader turns the text of a charset a mail program wrote (windows-1251, koi8-r, utf-8 …) into UTF-8.
func charsetReader(charset string, input io.Reader) (io.Reader, error) {
	label := strings.ToLower(strings.TrimSpace(charset))
	if label == "" || label == "utf-8" || label == "utf8" || label == "us-ascii" || label == "ascii" {
		return input, nil
	}
	encoding, err := htmlindex.Get(label)
	if err != nil {
		return nil, fmt.Errorf("unknown charset %q", charset)
	}
	return transform.NewReader(input, encoding.NewDecoder()), nil
}

// decodeHeader decodes the encoded words of a header («=?utf-8?B?…?=»); an undecodable value is kept as it is.
func decodeHeader(value string) string {
	decoded, err := wordDecoder.DecodeHeader(value)
	if err != nil {
		return strings.TrimSpace(value)
	}
	return strings.TrimSpace(decoded)
}

// toUTF8 decodes a body in its charset; bytes that are not text of any charset are read as UTF-8 with replacements.
func toUTF8(body []byte, charset string) string {
	if reader, err := charsetReader(charset, bytes.NewReader(body)); err == nil {
		if decoded, err := io.ReadAll(reader); err == nil {
			body = decoded
		}
	}
	if !utf8.Valid(body) {
		return strings.ToValidUTF8(string(body), "�")
	}
	return string(body)
}

// transferDecoded removes the transfer encoding of a part; a broken encoding gives what could be decoded.
func transferDecoded(body []byte, encoding string) ([]byte, bool) {
	switch strings.ToLower(strings.TrimSpace(encoding)) {
	case "base64":
		// Mail programs break base64 into lines, some leave other blanks in it.
		clean := bytes.Map(func(r rune) rune {
			if r == '\r' || r == '\n' || r == ' ' || r == '\t' {
				return -1
			}
			return r
		}, body)
		out := make([]byte, base64.StdEncoding.DecodedLen(len(clean)))
		n, err := base64.StdEncoding.Decode(out, clean)
		if err != nil {
			// Padding left off by some programs.
			n2, err2 := base64.RawStdEncoding.Decode(out, bytes.TrimRight(clean, "="))
			if err2 == nil {
				return out[:n2], true
			}
			return out[:n], false
		}
		return out[:n], true
	case "quoted-printable":
		out, err := io.ReadAll(quotedprintable.NewReader(bytes.NewReader(body)))
		return out, err == nil
	}
	return body, true
}

var (
	tags       = regexp.MustCompile(`(?is)<(script|style|head)\b.*?</(script|style|head)\s*>|<!--.*?-->|<[^>]*>`)
	blockTags  = regexp.MustCompile(`(?i)<\s*(br|/p|/div|/tr|/li|/h[1-6]|/td|/th)\b[^>]*>`)
	blankLines = regexp.MustCompile(`\n{3,}`)
)

// htmlText is the text a person reads in an HTML part: no tags, no styles or scripts, entities decoded.
func htmlText(source string) string {
	text := blockTags.ReplaceAllString(source, "\n")
	text = tags.ReplaceAllString(text, " ")
	text = html.UnescapeString(text)
	return blankLines.ReplaceAllString(text, "\n\n")
}

// addresses reads a list of addresses of a header; what is not an address list is kept as the words it holds.
func addresses(value string) []string {
	if strings.TrimSpace(value) == "" {
		return nil
	}
	list, err := (&mail.AddressParser{WordDecoder: wordDecoder}).ParseList(value)
	if err == nil {
		out := make([]string, 0, len(list))
		for _, address := range list {
			out = append(out, strings.ToLower(address.Address))
		}
		return out
	}
	out := []string{}
	for _, part := range strings.FieldsFunc(value, func(r rune) bool { return r == ',' || r == ';' }) {
		part = strings.TrimSpace(part)
		if open, close := strings.LastIndex(part, "<"), strings.LastIndex(part, ">"); open >= 0 && close > open {
			part = part[open+1 : close]
		}
		if part = strings.ToLower(strings.TrimSpace(part)); strings.Contains(part, "@") {
			out = append(out, part)
		}
	}
	return out
}

// reader gathers what the parts of a letter say.
type reader struct {
	letter *Letter
	text   strings.Builder
	parts  int
}

func (r *reader) addText(text string) {
	if strings.TrimSpace(text) == "" {
		return
	}
	if r.text.Len() >= maxTextBytes {
		r.letter.TextCut = true
		return
	}
	if r.text.Len() > 0 {
		r.text.WriteString("\n")
	}
	room := maxTextBytes - r.text.Len()
	if len(text) > room {
		// Cut on a whole character.
		cut := room
		for cut > 0 && !utf8.RuneStart(text[cut]) {
			cut--
		}
		text = text[:cut]
		r.letter.TextCut = true
	}
	r.text.WriteString(text)
}

func (r *reader) addFile(file Attachment) {
	if len(r.letter.Files) >= maxAttachments {
		r.letter.FilesCut = true
		return
	}
	r.letter.Files = append(r.letter.Files, file)
}

// partName is the file name a part gives itself, in Content-Disposition or the old «name» of Content-Type.
func partName(header map[string][]string, params map[string]string) string {
	get := func(key string) string {
		for name, values := range header {
			if strings.EqualFold(name, key) && len(values) > 0 {
				return values[0]
			}
		}
		return ""
	}
	if disposition := get("Content-Disposition"); disposition != "" {
		if _, dispositionParams, err := mime.ParseMediaType(disposition); err == nil {
			if name := dispositionParams["filename"]; name != "" {
				return decodeHeader(name)
			}
		}
	}
	return decodeHeader(params["name"])
}

func headerValue(header map[string][]string, key string) string {
	for name, values := range header {
		if strings.EqualFold(name, key) && len(values) > 0 {
			return values[0]
		}
	}
	return ""
}

// part reads one part of a letter: text goes to the text, files to the files, a multipart to its parts, an attached
// letter (message/rfc822) is read as a letter inside the letter — and is a file too, as a mail program shows it.
func (r *reader) part(header map[string][]string, body []byte, depth int) {
	r.parts++
	if r.parts > maxParts || depth > maxDepth {
		r.letter.FilesCut = true
		return
	}
	contentType := headerValue(header, "Content-Type")
	mediaType, params, err := mime.ParseMediaType(contentType)
	if err != nil || mediaType == "" {
		mediaType, params = "text/plain", map[string]string{}
	}
	mediaType = strings.ToLower(mediaType)
	if strings.HasPrefix(mediaType, "multipart/") {
		boundary := params["boundary"]
		if boundary == "" {
			r.letter.Problems = append(r.letter.Problems, "damaged")
			r.addText(toUTF8(body, ""))
			return
		}
		parts := multipart.NewReader(bytes.NewReader(body), boundary)
		for {
			next, err := parts.NextRawPart()
			if errors.Is(err, io.EOF) {
				return
			}
			if err != nil {
				r.letter.Problems = append(r.letter.Problems, "damaged")
				return
			}
			content, err := io.ReadAll(io.LimitReader(next, MaxLetterBytes))
			if err != nil {
				r.letter.Problems = append(r.letter.Problems, "damaged")
				return
			}
			r.part(next.Header, content, depth+1)
		}
	}
	decoded, whole := transferDecoded(body, headerValue(header, "Content-Transfer-Encoding"))
	if !whole {
		r.letter.Problems = append(r.letter.Problems, "damaged")
	}
	name := partName(header, params)
	disposition := strings.ToLower(headerValue(header, "Content-Disposition"))
	attached := strings.HasPrefix(disposition, "attachment") || name != ""
	switch {
	case mediaType == "message/rfc822":
		r.addFile(Attachment{Name: nameOr(name, "letter.eml"), ContentType: mediaType, Data: decoded})
		if inner, err := mail.ReadMessage(bytes.NewReader(decoded)); err == nil {
			r.addText(decodeHeader(inner.Header.Get("Subject")))
			content, _ := io.ReadAll(io.LimitReader(inner.Body, MaxLetterBytes))
			r.part(inner.Header, content, depth+1)
		}
	case !attached && mediaType == "text/plain":
		r.addText(toUTF8(decoded, params["charset"]))
	case !attached && mediaType == "text/html":
		r.addText(htmlText(toUTF8(decoded, params["charset"])))
	case !attached && strings.HasPrefix(mediaType, "text/"):
		// text/enriched, text/calendar …: the words are read as they are.
		r.addText(toUTF8(decoded, params["charset"]))
	default:
		inline := strings.HasPrefix(disposition, "inline") || headerValue(header, "Content-ID") != ""
		r.addFile(Attachment{Name: nameOr(name, "attachment"), ContentType: mediaType, Data: decoded, Inline: inline && !strings.HasPrefix(disposition, "attachment")})
	}
}

func nameOr(name, fallback string) string {
	if strings.TrimSpace(name) == "" {
		return fallback
	}
	return name
}

// Parse reads a letter as the mail server passes it on (RFC 5322 with MIME). recipients are the addresses of the
// envelope: the mail server knows them, the headers may not name them all (Bcc).
func Parse(raw []byte, recipients []string) (*Letter, error) {
	if len(raw) > MaxLetterBytes {
		return nil, errors.New("letter too large")
	}
	message, err := mail.ReadMessage(bytes.NewReader(raw))
	if err != nil {
		return nil, err
	}
	letter := &Letter{Size: len(raw), SHA256: hex.EncodeToString(cryptomod.Sum(raw))}
	if from := addresses(message.Header.Get("From")); len(from) > 0 {
		letter.From = from[0]
	}
	letter.Subject = decodeHeader(message.Header.Get("Subject"))
	letter.MessageID = strings.Trim(strings.TrimSpace(message.Header.Get("Message-ID")), "<>")
	seen := map[string]bool{}
	add := func(address string) {
		address = strings.ToLower(strings.Trim(strings.TrimSpace(address), "<>"))
		if address != "" && !seen[address] {
			seen[address] = true
			letter.Recipients = append(letter.Recipients, address)
		}
	}
	for _, address := range recipients {
		add(address)
	}
	if len(letter.Recipients) == 0 {
		for _, key := range []string{"To", "Cc", "Bcc"} {
			for _, address := range addresses(message.Header.Get(key)) {
				add(address)
			}
		}
	}
	body, err := io.ReadAll(io.LimitReader(message.Body, MaxLetterBytes))
	if err != nil {
		return nil, err
	}
	r := &reader{letter: letter}
	r.part(message.Header, body, 0)
	letter.Text = r.text.String()
	return letter, nil
}
