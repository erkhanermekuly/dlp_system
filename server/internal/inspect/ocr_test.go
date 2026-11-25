package inspect

import (
	"bytes"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// TestMain lets the test program stand in for the two readers of text on pictures, the way the tests of os/exec
// do: run as «tesseract» (--list-langs, or stdin stdout …) or as the second reader (--ocr-image) it plays that
// reader and exits; otherwise it runs the tests.
//
// A picture of these tests is the three bytes a JPEG begins with, then what Tesseract is to read, a zero byte,
// and what the second reader is to read. «!fail» makes a reader end with an error, «!hang» makes it never answer.
func TestMain(m *testing.M) {
	if len(os.Args) > 1 {
		switch os.Args[1] {
		case "--list-langs":
			fmt.Print("List of available languages in \"tessdata\" (3):\nkaz\nrus\neng\n")
			os.Exit(0)
		case "stdin":
			playReader(0)
		case "--ocr-image":
			playReader(1)
		}
	}
	os.Exit(m.Run())
}

func playReader(part int) {
	picture, _ := io.ReadAll(os.Stdin)
	parts := bytes.SplitN(bytes.TrimPrefix(picture, jpegStart), []byte{0}, 2)
	text := ""
	if part < len(parts) {
		text = string(parts[part])
	}
	switch text {
	case "!fail":
		os.Exit(3)
	case "!hang":
		time.Sleep(time.Minute)
	}
	fmt.Print(text)
	os.Exit(0)
}

var jpegStart = []byte{0xff, 0xd8, 0xff}

func drawn(tesseract, second string) []byte {
	return append(append(append([]byte{}, jpegStart...), tesseract...), append([]byte{0}, second...)...)
}

// readers puts the readers of the test in force: this program, or none.
func readers(t *testing.T, tesseract, second bool) {
	t.Helper()
	program, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("DLP_OCR_LANGUAGES", "")
	t.Setenv("DLP_TESSERACT", "off")
	if tesseract {
		t.Setenv("DLP_TESSERACT", program)
	}
	t.Setenv("DLP_OCR_EXTRA", "")
	if second {
		t.Setenv("DLP_OCR_EXTRA", program)
	}
}

// The texts of the two readers are merged as the Windows agent merged them (agent-windows/ImageText.cs, Read).
func TestReadingsOfTwoReadersAreMerged(t *testing.T) {
	cases := []struct{ name, first, second, want string }{
		{"a line both read alike is kept once", "ЖЕКЕ КУӘЛІК № 012345678\nҚҰПИЯ", "Жеке куәлік №012345678\nКУПИЯ", "ЖЕКЕ КУӘЛІК № 012345678\nҚҰПИЯ\nКУПИЯ"},
		{"a number Tesseract cut short comes from the second reader", "ЖСН 90051530001", "ЖСН 900515300018", "ЖСН 90051530001\nЖСН 900515300018"},
		{"Tesseract read nothing", "", "ИИН 900515300018\n\nИИН 900515300018\nОБРАЗЕЦ", "ИИН 900515300018\nОБРАЗЕЦ"},
		{"Tesseract read only spaces", "  \n ", "ИИН 900515300018", "ИИН 900515300018"},
		{"the second reader read nothing", "Құпия\nдербес деректер", "", "Құпия\nдербес деректер"},
		{"neither read anything", "", "", ""},
		{"a line of the second reader is not repeated", "первая", "вторая\nВТОРАЯ.\nтретья", "первая\nвторая\nтретья"},
		{"a line without letters or digits is like an empty one", "текст\n\nещё", "---\nновое", "текст\n\nещё\nновое"},
		{"a line without letters or digits is kept once when Tesseract had no empty line", "текст", "---\n***\nновое", "текст\n---\nновое"},
		{"blank lines of the second reader are dropped", "один", "\n  \nдва\n", "один\nдва"},
	}
	for _, c := range cases {
		if got := mergeReadings(c.first, c.second); got != c.want {
			t.Errorf("%s: %q, want %q", c.name, got, c.want)
		}
	}
	if lineKey("  Жеке-Куәлік № 0123 ") != "жекекуәлік0123" {
		t.Errorf("the key of a line: %q", lineKey("  Жеке-Куәлік № 0123 "))
	}
}

// Without DLP_OCR_EXTRA nothing changes: Tesseract alone reads, and without Tesseract nothing does.
func TestWithoutTheSecondReaderNothingChanges(t *testing.T) {
	readers(t, false, false)
	if findOCR() != nil || OCRLanguages() != "" {
		t.Fatal("a reader was found where there is none")
	}
	expect(t, "a picture without readers", drawn("ИИН "+iin, "ИИН "+iin), "not_inspected", "ocr_unavailable", "picture")

	readers(t, true, false)
	engine := findOCR()
	if engine == nil || engine.extra != "" || engine.languages != "kaz+rus+eng" || OCRLanguages() != "kaz+rus+eng" {
		t.Fatalf("Tesseract alone: %+v", engine)
	}
	result := expect(t, "a picture read by Tesseract", drawn("ИИН 9005 1530 0018", "паспорт N12345678"), "inspected", "", "picture", "kz_iin")
	if got := counts(result); got["kz_id_document"] != 0 || result.Text != "ИИН "+iin || !result.OCR {
		t.Fatalf("the second reader was asked without being named: %v %q", got, result.Text)
	}

	// A program that is not there is no reader.
	t.Setenv("DLP_OCR_EXTRA", filepath.Join(t.TempDir(), "absent-reader.exe"))
	if engine := findOCR(); engine == nil || engine.extra != "" {
		t.Fatalf("a missing program was taken for a reader: %+v", engine)
	}
	t.Setenv("DLP_OCR_EXTRA", "off")
	if engine := findOCR(); engine == nil || engine.extra != "" {
		t.Fatalf("«off» was taken for a reader: %+v", engine)
	}
}

// The second reader alone: found as an engine, its digit groups joined; the languages still tell of Tesseract.
func TestSecondReaderAlone(t *testing.T) {
	readers(t, false, true)
	engine := findOCR()
	if engine == nil || engine.program != "" || engine.extra == "" || engine.languages != "" {
		t.Fatalf("the second reader alone: %+v", engine)
	}
	if OCRLanguages() != "" {
		t.Fatal("languages of Tesseract were named without Tesseract")
	}
	result := expect(t, "a picture read by the second reader", drawn("!fail", "УДОСТОВЕРЕНИЕ ЛИЧНОСТИ № 012345678\r\nИИН 9005 1530 0018\r\n"), "inspected", "", "picture", "kz_iin", "kz_id_document")
	if !result.OCR || result.Text != "УДОСТОВЕРЕНИЕ ЛИЧНОСТИ № 012345678\nИИН "+iin {
		t.Fatalf("the text of the second reader: %q", result.Text)
	}
	// A picture no reader could open was not looked at; a picture without text was, and nothing is on it.
	unread := expect(t, "a picture the second reader could not read", drawn("x", "!fail"), "not_inspected", "unread_picture", "picture")
	if !unread.Partial || unread.UnreadPictures != 1 {
		t.Fatalf("an unread picture is not told: %+v", unread)
	}
	expect(t, "a picture without text", drawn("x", ""), "not_inspected", "no_extractable_text", "picture")
}

// Both readers: Tesseract knows the Kazakh letters, the second reader the digits; a failing reader does not take
// the other with it, and a reader that hangs is stopped when the time is out.
func TestBothReaders(t *testing.T) {
	readers(t, true, true)
	engine := findOCR()
	if engine == nil || engine.program == "" || engine.extra == "" || engine.languages != "kaz+rus+eng" {
		t.Fatalf("both readers: %+v", engine)
	}
	picture := drawn("ЖЕКЕ КУӘЛІК № 012345678\nЖСН 9005 1530 001\nҚҰПИЯ", "ЖЕКЕ КУЭЛІК № 012345678\nЖСН 9005 1530 0018\nКУПИЯ")
	want := "ЖЕКЕ КУӘЛІК № 012345678\nЖСН 90051530001\nҚҰПИЯ\nЖЕКЕ КУЭЛІК № 012345678\nЖСН " + iin + "\nКУПИЯ"
	read := func(picture []byte, budget time.Duration) string {
		text, _ := engine.read(picture, budget)
		return text
	}
	if got := read(picture, 8*time.Second); got != want {
		t.Fatalf("merged text: %q, want %q", got, want)
	}
	result := expect(t, "a picture read by both", picture, "inspected", "", "picture", "kz_iin", "kz_id_document", "confidential_marker")
	if got := counts(result); got["kz_iin"] != 1 || got["kz_id_document"] != 1 || !result.OCR {
		t.Fatalf("a number both readers read was counted twice: %v", got)
	}
	if got := read(drawn("Құпия", "!fail"), 8*time.Second); got != "Құпия" {
		t.Fatalf("the second reader failed and took Tesseract with it: %q", got)
	}
	if got := read(drawn("!fail", "ИИН "+iin), 8*time.Second); got != "ИИН "+iin {
		t.Fatalf("Tesseract failed and took the second reader with it: %q", got)
	}
	started := time.Now()
	if got := read(drawn("Құпия", "!hang"), time.Second); got != "Құпия" || time.Since(started) > 10*time.Second {
		t.Fatalf("a second reader that hangs: %q after %s", got, time.Since(started))
	}
	// The same picture inside a Word document.
	document := zipOf(t,
		[2]any{"[Content_Types].xml", []byte(`<Types/>`)},
		[2]any{"word/document.xml", []byte(`<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"><w:body/></w:document>`)},
		[2]any{"word/media/image1.jpeg", picture})
	expect(t, "a picture in a document read by both", document, "inspected", "", "docx", "kz_iin", "confidential_marker")
}
