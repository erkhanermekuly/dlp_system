// Package inspect extracts text from documents. It runs only inside the short-lived worker process
// (dlp-server inspect-worker): input of at most 1 MiB, bounded unpacking, ten seconds given by the parent.
package inspect

import (
	"archive/zip"
	"bytes"
	"encoding/base64"
	"encoding/json"
	"encoding/xml"
	"errors"
	"io"
	"strings"
	"unicode/utf8"

	"github.com/ledongthuc/pdf"
)

// Request is what the server sends to the worker; Result is what comes back.
type Request struct {
	Filename string `json:"filename"`
	Data     string `json:"data"` // base64
}

type Result struct {
	Status string `json:"status"` // inspected | not_inspected
	Reason string `json:"reason,omitempty"`
	Text   string `json:"text,omitempty"`
}

const maxText = 100000

func clip(text string) string {
	if utf8.RuneCountInString(text) <= maxText {
		return text
	}
	return string([]rune(text)[:maxText])
}

// Extract returns the text of a document, chosen by its extension.
func Extract(name string, data []byte) (string, error) {
	extension := ""
	if dot := strings.LastIndex(name, "."); dot >= 0 {
		extension = strings.ToLower(name[dot+1:])
	}
	switch extension {
	case "txt", "csv", "log":
		data = bytes.TrimPrefix(data, []byte("\xef\xbb\xbf"))
		if !utf8.Valid(data) {
			return "", errors.New("Кодировка не UTF-8")
		}
		return clip(string(data)), nil
	case "pdf":
		return pdfText(data)
	case "docx", "xlsx", "pptx":
		return officeText(data)
	}
	return "", errors.New("Неподдерживаемый формат")
}

func pdfText(data []byte) (text string, err error) {
	defer func() {
		// The PDF library reports some malformed files by panicking.
		if recover() != nil {
			text, err = "", errors.New("Повреждённый документ")
		}
	}()
	reader, err := pdf.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		if strings.Contains(strings.ToLower(err.Error()), "encrypt") {
			return "", errors.New("Зашифрованный документ")
		}
		return "", errors.New("Повреждённый документ")
	}
	pages := reader.NumPage()
	if pages > 100 {
		return "", errors.New("Лимит 100 страниц")
	}
	var out strings.Builder
	for number := 1; number <= pages; number++ {
		page := reader.Page(number)
		if page.V.IsNull() {
			continue
		}
		content, err := page.GetPlainText(nil)
		if err != nil {
			continue
		}
		out.WriteString(clip(content))
		out.WriteString("\n")
		if out.Len() > 4*maxText {
			break
		}
	}
	return clip(out.String()), nil
}

func officeText(data []byte) (string, error) {
	archive, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		return "", errors.New("Повреждённый документ")
	}
	var total uint64
	for _, entry := range archive.File {
		total += entry.UncompressedSize64
		if entry.Flags&1 != 0 {
			return "", errors.New("Зашифрованный документ")
		}
	}
	if len(archive.File) > 2000 || total > 8<<20 {
		return "", errors.New("Превышен лимит распаковки")
	}
	var parts []string
	for _, entry := range archive.File {
		if !strings.HasSuffix(entry.Name, ".xml") || !(strings.HasPrefix(entry.Name, "word/") || strings.HasPrefix(entry.Name, "xl/") || strings.HasPrefix(entry.Name, "ppt/slides/")) {
			continue
		}
		file, err := entry.Open()
		if err != nil {
			return "", errors.New("Повреждённый документ")
		}
		blob, err := io.ReadAll(io.LimitReader(file, 8<<20+1))
		file.Close()
		if err != nil || len(blob) > 8<<20 {
			return "", errors.New("Превышен лимит распаковки")
		}
		if bytes.Contains(blob, []byte("<!DOCTYPE")) || bytes.Contains(blob, []byte("<!ENTITY")) {
			return "", errors.New("DTD запрещён")
		}
		var words []string
		decoder := xml.NewDecoder(bytes.NewReader(blob))
		for {
			token, err := decoder.Token()
			if err == io.EOF {
				break
			}
			if err != nil {
				return "", errors.New("Повреждённый документ")
			}
			if chars, ok := token.(xml.CharData); ok {
				words = append(words, string(chars))
			}
		}
		parts = append(parts, strings.Join(words, " "))
	}
	return clip(strings.Join(parts, "\n")), nil
}

// Worker serves one request: JSON on input, JSON on output. It never fails; a problem is a "not_inspected" answer.
func Worker(input io.Reader, output io.Writer) {
	result := Result{Status: "not_inspected"}
	var request Request
	data, err := io.ReadAll(io.LimitReader(input, 4<<20))
	if err == nil {
		err = json.Unmarshal(data, &request)
	}
	var raw []byte
	if err == nil {
		raw, err = base64.StdEncoding.DecodeString(request.Data)
	}
	if err == nil {
		var text string
		if text, err = Extract(request.Filename, raw); err == nil {
			if strings.TrimSpace(text) == "" {
				err = errors.New("Нет извлекаемого текста; требуется OCR или другой парсер")
			} else {
				result = Result{Status: "inspected", Text: text}
			}
		}
	}
	if err != nil {
		reason := []rune(err.Error())
		if len(reason) > 200 {
			reason = reason[:200]
		}
		result.Reason = string(reason)
	}
	_ = json.NewEncoder(output).Encode(result)
}
