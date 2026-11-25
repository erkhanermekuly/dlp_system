package inspect

import (
	"bytes"
	"encoding/binary"
	"math"
	"strings"
	"testing"
	"unicode/utf16"
)

// A file of the older formats of Office, as far as these tests need one: the signature of the container, bytes that
// are no text, and the parts given.
func legacyFile(parts ...[]byte) []byte {
	file := append([]byte{}, oleSignature...)
	noise := []byte{0x00, 0xfe, 0x01, 0xc8, 0x90, 0x13, 0x00, 0x00, 0xff, 0xff, 0x05, 0x80}
	for i := 0; i < 80; i++ {
		file = append(file, noise...)
	}
	for _, part := range parts {
		file = append(file, part...)
		file = append(file, noise...)
	}
	return file
}

// wide is a text as Word and Excel store one with Cyrillic letters: two bytes a character.
func wide(text string) []byte {
	var out []byte
	for _, unit := range utf16.Encode([]rune(text)) {
		out = binary.LittleEndian.AppendUint16(out, unit)
	}
	return out
}

// cell is a cell of an Excel sheet that holds a number: the record NUMBER.
func cell(value float64) []byte {
	record := append([]byte{}, numberRecord...)
	record = append(record, 1, 0, 1, 0, 15, 0)
	return binary.LittleEndian.AppendUint64(record, math.Float64bits(value))
}

func TestTheOlderFormatsOfOfficeAreRead(t *testing.T) {
	// A letter of Word: the paragraphs end with a carriage return, a table cell with the mark 0x07.
	letter := legacyFile(wide("Студент Иванов Иван\rИИН\x07" + iin + "\x07\rМедицинская справка, диагноз: бронхит\r"))
	if Detect(letter) != "ms_office_97" {
		t.Fatalf("the file of the test is told as %s", Detect(letter))
	}
	result := expect(t, "a letter of Word 97", letter, "inspected", "", "ms_office_97", "kz_iin", "medical_data")
	if !strings.Contains(result.Text, "Студент Иванов Иван") || !strings.Contains(result.Text, iin) {
		t.Errorf("the text of the letter: %q", result.Text)
	}
	// The text at an odd place of the file is read as well.
	expect(t, "a text at an odd place", legacyFile([]byte{0x01}, wide("Удостоверение личности № 012345678, ИИН "+iin)), "inspected", "", "ms_office_97", "kz_iin", "kz_id_document")
	// A text of Latin letters and digits alone is stored one byte a character.
	expect(t, "a packed text", legacyFile([]byte("IBAN KZ86125KZT5004100100, card 4111 1111 1111 1111")), "inspected", "", "ms_office_97", "iban_kz", "payment_card")
	// A sheet of Excel: the numbers typed into cells are no text. The second one lost its leading zero.
	sheet := expect(t, "a sheet of Excel 97", legacyFile(wide("Список студентов группы"), cell(900515300018), cell(60203550486), cell(3.5), cell(42), cell(1e20)), "inspected", "", "ms_office_97", "kz_iin")
	if got := counts(sheet)["kz_iin"]; got != 2 {
		t.Errorf("two numbers of the sheet are ИИН, found %d in %q", got, sheet.Text)
	}
	if strings.Contains(sheet.Text, "3.5") || strings.Contains(sheet.Text, "\n42\n") {
		t.Errorf("a number that is no identifier was taken for text: %q", sheet.Text)
	}
	// Nothing to find: read, and clean. Nothing to read at all: a format nobody reads, as before.
	expect(t, "a clean letter", legacyFile(wide("Расписание занятий на неделю")), "inspected", "", "ms_office_97")
	expect(t, "a container without text", legacyFile(), "not_inspected", "unsupported_format", "ms_office_97")
	// Bytes that are no text do not become one: no run of signs, no short scrap.
	if text := legacyText(legacyFile([]byte("ab"), wide("нет"), []byte("--------========"), wide("----")), 1000); strings.TrimSpace(text) != "" {
		t.Errorf("scraps were taken for text: %q", text)
	}
	if text := legacyText(legacyFile(wide(strings.Repeat("текст ", 100))), 50); len([]rune(text)) > 700 {
		t.Errorf("the limit of the text was not kept: %d characters", len([]rune(text)))
	}
}

func TestPicturesInsideTheOlderFormatsAreRead(t *testing.T) {
	readers(t, true, false)
	// A JPEG as a camera writes it: a preview inside (with an end of its own), then the picture. The readers of
	// these tests «read» the bytes after the start of the picture.
	preview := []byte{0xff, 0xd8, 0xff, 0xdb, 0x00, 0x04, 1, 2, 0xff, 0xd9}
	var photo bytes.Buffer
	photo.Write([]byte{0xff, 0xd8, 0xff, 0xe1})
	_ = binary.Write(&photo, binary.BigEndian, uint16(2+len(preview)))
	photo.Write(preview)
	text := []byte("ИИН " + iin)
	photo.Write([]byte{0xff, 0xfe})
	_ = binary.Write(&photo, binary.BigEndian, uint16(2+len(text)))
	photo.Write(text)
	photo.Write([]byte{0xff, 0xda, 0x00, 0x02, 0x11, 0xff, 0x00, 0x22, 0xff, 0xd0, 0x33, 0xff, 0xd9})

	carved := carvedPictures(legacyFile(wide("Заявление"), photo.Bytes(), []byte{0xff, 0xd8, 0xff, 0x00}), 10)
	if len(carved) != 1 || !bytes.Equal(carved[0], photo.Bytes()) {
		t.Fatalf("%d pictures carved; the whole photo: %v", len(carved), len(carved) == 1 && bytes.Equal(carved[0], photo.Bytes()))
	}
	result := expect(t, "a photo pasted into a letter of Word 97", legacyFile(wide("Заявление о приёме"), photo.Bytes()), "inspected", "", "ms_office_97", "kz_iin")
	if !result.OCR {
		t.Error("the photo was not read")
	}
	// A PNG is followed by its chunks to the one that ends it.
	png := []byte{0x89, 'P', 'N', 'G', 0x0d, 0x0a, 0x1a, 0x0a, 0, 0, 0, 2, 'I', 'D', 'A', 'T', 7, 7, 0, 0, 0, 0, 0, 0, 0, 0, 'I', 'E', 'N', 'D', 0, 0, 0, 0}
	if end := pngEnd(append(png, 9, 9, 9), 0); end != len(png) {
		t.Errorf("the end of a PNG: %d, want %d", end, len(png))
	}
	if pngEnd(png[:20], 0) != 0 || jpegEnd([]byte{0xff, 0xd8, 0xff, 0xe0, 0x00}, 0) != 0 {
		t.Error("a picture cut short was given an end")
	}
	// Without a reader a letter with a photo is not passed as read. (A real photo holds no characters, unlike the
	// photo above, whose «text» the readers of the tests find in its bytes.)
	readers(t, false, false)
	blind := []byte{0xff, 0xd8, 0xff, 0xda, 0x00, 0x02, 0x11, 0x80, 0x22, 0x81, 0xff, 0xd9}
	expect(t, "a letter of Word 97 with a photo and no reader", legacyFile(wide("Заявление о приёме"), blind), "not_inspected", "ocr_unavailable", "ms_office_97")
}
