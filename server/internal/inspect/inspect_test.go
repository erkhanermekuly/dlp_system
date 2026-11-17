package inspect

import (
	"archive/tar"
	"fmt"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/text/encoding/charmap"

	"universitydlp/internal/core"
)

const iin = "900515300018"

func counts(result Result) map[string]int {
	out := map[string]int{}
	for _, item := range result.Classifications {
		out[item["id"].(string)] = int(item["count"].(float64))
	}
	return out
}

func expect(t *testing.T, name string, data []byte, status, reason, format string, found ...string) Result {
	t.Helper()
	result := Inspect(data)
	got := counts(result)
	ok := result.Status == status && (reason == "" || result.Reason == reason) && (format == "" || result.Format == format)
	for _, id := range found {
		ok = ok && got[id] > 0
	}
	if !ok {
		t.Fatalf("%s: expected %s/%s/%s with %v, got %s/%s/%s with %v", name, status, reason, format, found, result.Status, result.Reason, result.Format, got)
	}
	return result
}

func sample(t *testing.T, name string) []byte {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("testdata", name))
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func zipOf(t *testing.T, entries ...[2]any) []byte {
	t.Helper()
	var out bytes.Buffer
	archive := zip.NewWriter(&out)
	for _, entry := range entries {
		name := entry[0].(string)
		method := zip.Deflate
		if name == "mimetype" {
			method = zip.Store
		}
		writer, err := archive.CreateHeader(&zip.FileHeader{Name: name, Method: method})
		if err != nil {
			t.Fatal(err)
		}
		writer.Write(entry[1].([]byte))
	}
	archive.Close()
	return out.Bytes()
}

func docx(t *testing.T, text string) []byte {
	return zipOf(t,
		[2]any{"[Content_Types].xml", []byte(`<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"/>`)},
		[2]any{"word/document.xml", []byte(`<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"><w:body><w:p><w:r><w:t>` + text + `</w:t></w:r></w:p></w:body></w:document>`)})
}

func odt(t *testing.T, text string) []byte {
	return zipOf(t,
		[2]any{"mimetype", []byte("application/vnd.oasis.opendocument.text")},
		[2]any{"content.xml", []byte(`<office:document-content xmlns:office="urn:oasis:names:tc:opendocument:xmlns:office:1.0" xmlns:text="urn:oasis:names:tc:opendocument:xmlns:text:1.0"><office:body><office:text><text:p>` + text + `</text:p></office:text></office:body></office:document-content>`)})
}

func tarGz(t *testing.T, entries ...[2]any) []byte {
	t.Helper()
	var plain bytes.Buffer
	archive := tar.NewWriter(&plain)
	for _, entry := range entries {
		data := entry[1].([]byte)
		archive.WriteHeader(&tar.Header{Name: entry[0].(string), Mode: 0o600, Size: int64(len(data)), Typeflag: tar.TypeReg})
		archive.Write(data)
	}
	archive.Close()
	var packed bytes.Buffer
	writer := gzip.NewWriter(&packed)
	writer.Write(plain.Bytes())
	writer.Close()
	return packed.Bytes()
}

func encryptedOffice() []byte {
	file := make([]byte, 1024)
	copy(file, oleSignature)
	file[0x1e] = 9
	for i, r := range "Root Entry" {
		file[512+2*i] = byte(r)
	}
	for i, r := range "EncryptedPackage" {
		file[512+128+2*i] = byte(r)
	}
	return file
}

// The same samples as the self-test of the agent (agent-windows/ArchiveSelfTest.cs): the two parsers answer alike.
func TestArchivesAndFormats(t *testing.T) {
	expect(t, "plain.rar", sample(t, "plain.rar"), "inspected", "", "rar", "kz_iin", "confidential_marker")
	solid := expect(t, "solid.rar", sample(t, "solid.rar"), "inspected", "", "rar", "kz_iin")
	if solid.Documents != 3 {
		t.Fatalf("solid RAR: %d documents read", solid.Documents)
	}
	expect(t, "plain.7z", sample(t, "plain.7z"), "inspected", "", "7z", "kz_iin")
	for _, name := range []string{"encrypted-files.rar", "encrypted-headers.rar", "encrypted-files.7z", "encrypted-headers.7z", "encrypted-zipcrypto.zip", "encrypted-aes.zip"} {
		expect(t, name, sample(t, name), "not_inspected", "encrypted", "")
	}

	word := docx(t, "Заявление. ИИН "+iin+".")
	zipped := expect(t, "documents.zip", zipOf(t, [2]any{"заявление.docx", word}, [2]any{"readme.txt", []byte("Обычный текст.")}), "inspected", "", "zip", "kz_iin")
	if zipped.Documents != 2 {
		t.Fatalf("ZIP: %d documents read", zipped.Documents)
	}
	card := odt(t, "Номер карты 4111 1111 1111 1111, ИИН "+iin)
	expect(t, "nested.tar.gz", tarGz(t, [2]any{"inner.zip", zipOf(t, [2]any{"карта.odt", card})}, [2]any{"clean.txt", []byte("ничего")}), "inspected", "", "gzip", "kz_iin", "payment_card")

	locked := sample(t, "encrypted-zipcrypto.zip")
	expect(t, "clean-with-locked.zip", zipOf(t, [2]any{"locked.zip", locked}, [2]any{"readme.txt", []byte("Обычный текст.")}), "not_inspected", "encrypted", "")
	if partial := expect(t, "found-with-locked.zip", zipOf(t, [2]any{"locked.zip", locked}, [2]any{"заявление.docx", word}), "inspected", "", "", "kz_iin"); !partial.Partial {
		t.Fatal("an archive with an unreadable member was not marked partial")
	}

	deep := []byte("ИИН " + iin)
	for level := 0; level < 7; level++ {
		deep = zipOf(t, [2]any{"level.zip", deep})
	}
	expect(t, "deep.zip", deep, "not_inspected", "archive_depth", "")
	expect(t, "bomb.zip", zipOf(t, [2]any{"zeros.txt", make([]byte, 40<<20)}), "not_inspected", "size_limit", "")

	expect(t, "renamed document", word, "inspected", "", "docx", "kz_iin")
	expect(t, "renamed program", append([]byte("MZ\x90\x00"), make([]byte, 4092)...), "not_inspected", "unsupported_format", "program")

	// The letters of «құпия» as RTF writes letters outside its code page: a backslash, u, the number, a fallback.
	kazakh := ""
	for _, code := range []int{1179, 1201, 1087, 1080, 1103} {
		kazakh += fmt.Sprintf("%cu%d?", 92, code)
	}
	rtf := `{\rtf1\ansi\ansicpg1251{\fonttbl{\f0 Arial;}}{\*\generator Test;}\f0 \'c8\'c8\'cd ` + iin + ` ` + kazakh + `\par}`
	expect(t, "letter.rtf", []byte(rtf), "inspected", "", "rtf", "kz_iin", "confidential_marker")
	expect(t, "card.odt", card, "inspected", "", "odt", "payment_card")
	old, _ := charmap.Windows1251.NewEncoder().Bytes([]byte("Паспорт N12345678, конфиденциально"))
	expect(t, "cp1251.txt", old, "inspected", "", "text", "kz_id_document", "confidential_marker")
	unicode := []byte{0xff, 0xfe}
	for _, r := range "ИИН " + iin {
		unicode = append(unicode, byte(r), byte(r>>8))
	}
	expect(t, "utf16.txt", unicode, "inspected", "", "text", "kz_iin")
	expect(t, "contract.docx", encryptedOffice(), "not_inspected", "encrypted", "ms_office_encrypted")
}

// The tally counts each value once across the documents of an archive, like the agent.
func TestTallyAcrossDocuments(t *testing.T) {
	result := Inspect(zipOf(t, [2]any{"a.txt", []byte("ИИН " + iin)}, [2]any{"b.txt", []byte("снова ИИН " + iin + ", тел. +7 701 123 45 67 и 8 (701) 123-45-67")}))
	if got := counts(result); got["kz_iin"] != 1 || got["kz_phone"] != 1 {
		t.Fatalf("distinct values were not counted once: %v", got)
	}
	if !strings.Contains(result.Text, iin) {
		t.Fatal("the text for the rules on words is missing")
	}
}

// The condition «content not inspected» (CI-09).
func TestUninspectedCondition(t *testing.T) {
	rule := core.PolicyConfig{Channel: "file", Condition: "uninspected", Value: "encrypted", InspectContent: true, Location: "any"}
	decide := func(event string, details core.M) bool {
		return core.Evaluate(&rule, event, details, false)["matched"] == true
	}
	if !decide("file.inspected", core.M{"inspection_status": "not_inspected", "reason": "encrypted"}) ||
		decide("file.inspected", core.M{"inspection_status": "not_inspected", "reason": "unsupported_format"}) ||
		decide("file.inspected", core.M{"inspection_status": "inspected"}) ||
		decide("file.created", core.M{"inspection_status": "not_inspected", "reason": "encrypted"}) {
		t.Fatal("the rule «content not inspected: encrypted» was decided wrongly")
	}
	rule.Value = ""
	if !decide("file.inspection_failed", core.M{"inspection_status": "not_inspected", "reason": "damaged"}) {
		t.Fatal("a rule without reasons did not match a damaged file")
	}
	web := core.PolicyConfig{Channel: "web", Condition: "uninspected", Value: "encrypted", InspectContent: true, Location: "any"}
	if core.Evaluate(&web, core.LetterEvent, core.M{"inspection_status": "not_inspected", "reason": "encrypted"}, false)["matched"] == true {
		t.Fatal("a letter was decided by «content not inspected»")
	}
	bad := core.PolicyConfig{Name: "Проверка", Channel: "file", Category: "x", Condition: "uninspected", Value: "encrypted, nonsense", InspectContent: true, Severity: "high", Mode: "block", MinimumMatches: 1, USBAction: "observe", Location: "removable"}
	if bad.Validate() == nil {
		t.Fatal("an unknown reason was accepted")
	}
	bad.Value = " encrypted , damaged "
	if err := bad.Validate(); err != nil || bad.Value != "encrypted,damaged" {
		t.Fatalf("reasons were not normalised: %v %q", err, bad.Value)
	}
}

// Text on a picture in Kazakh (CI-05): read by Tesseract with the Kazakh language. Runs where Tesseract with
// tesseract-ocr-kaz is installed (the server image, Linux test stands); skipped elsewhere.
func TestOCRKazakh(t *testing.T) {
	engine := findOCR()
	if engine == nil || !strings.Contains(engine.languages, "kaz") {
		t.Skip("Tesseract with the Kazakh language is not installed here")
	}
	result := expect(t, "kazakh-id.jpg", sample(t, "kazakh-id.jpg"), "inspected", "", "picture", "kz_iin", "kz_id_document", "confidential_marker")
	if !result.OCR {
		t.Fatal("the picture was not marked as read by OCR")
	}
	// The same picture in a Word document and in a scan-like PDF is read too.
	picture := sample(t, "kazakh-id.jpg")
	expect(t, "picture in docx", zipOf(t,
		[2]any{"[Content_Types].xml", []byte(`<Types/>`)},
		[2]any{"word/document.xml", []byte(`<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"><w:body/></w:document>`)},
		[2]any{"word/media/image1.jpeg", picture}), "inspected", "", "docx", "kz_iin")
}
