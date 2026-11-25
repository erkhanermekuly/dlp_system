package inspect

import (
	"bytes"
	"compress/zlib"
	"fmt"
	"image"
	"image/png"
	"strings"
	"testing"
	"time"
)

// Every picture of a file is looked at (decision of the owner of 25.11.2026): the pages of a scan, the pictures of a
// PDF however the scanner stored them, a small picture pasted into a document. A picture nobody could read is told.

// grayPage is a page of the tests: a pattern no compression leaves alone.
func grayPage(width, height int) *image.Gray {
	page := image.NewGray(image.Rect(0, 0, width, height))
	for y := 0; y < height; y++ {
		for x := 0; x < width; x++ {
			page.Pix[y*page.Stride+x] = byte((x*7 + y*13 + x*y) % 251)
		}
	}
	return page
}

// pdfOf makes a PDF of one page with the pictures given, each as (dictionary of the image, bytes of its stream), and
// a line of text when one is given.
func pdfOf(text string, pictures ...[2][]byte) []byte {
	var body bytes.Buffer
	var offsets []int
	object := func(content []byte) int {
		offsets = append(offsets, body.Len())
		fmt.Fprintf(&body, "%d 0 obj\n", len(offsets))
		body.Write(content)
		body.WriteString("\nendobj\n")
		return len(offsets)
	}
	body.WriteString("%PDF-1.4\n")
	object([]byte("<< /Type /Catalog /Pages 2 0 R >>"))
	object([]byte("<< /Type /Pages /Kids [3 0 R] /Count 1 >>"))
	names := ""
	for i := range pictures {
		names += fmt.Sprintf("/Im%d %d 0 R ", i, 6+i)
	}
	object([]byte("<< /Type /Page /Parent 2 0 R /MediaBox [0 0 595 842] /Resources << /Font << /F1 4 0 R >> /XObject << " + names + ">> >> /Contents 5 0 R >>"))
	object([]byte("<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>"))
	content := "BT /F1 12 Tf 60 780 Td (" + text + ") Tj ET"
	object([]byte(fmt.Sprintf("<< /Length %d >>\nstream\n%s\nendstream", len(content), content)))
	for _, picture := range pictures {
		var item bytes.Buffer
		fmt.Fprintf(&item, "<< /Type /XObject /Subtype /Image %s /Length %d >>\nstream\n", picture[0], len(picture[1]))
		item.Write(picture[1])
		item.WriteString("\nendstream")
		object(item.Bytes())
	}
	xref := body.Len()
	fmt.Fprintf(&body, "xref\n0 %d\n0000000000 65535 f \n", len(offsets)+1)
	for _, offset := range offsets {
		fmt.Fprintf(&body, "%010d 00000 n \n", offset)
	}
	fmt.Fprintf(&body, "trailer\n<< /Size %d /Root 1 0 R >>\nstartxref\n%d\n%%%%EOF\n", len(offsets)+1, xref)
	return body.Bytes()
}

func deflated(data []byte) []byte {
	var out bytes.Buffer
	writer := zlib.NewWriter(&out)
	_, _ = writer.Write(data)
	_ = writer.Close()
	return out.Bytes()
}

func decoded(t *testing.T, stored []byte) *image.Gray {
	t.Helper()
	picture, err := png.Decode(bytes.NewReader(stored))
	if err != nil {
		t.Fatalf("a picture taken out of a PDF is no PNG: %v", err)
	}
	gray, ok := picture.(*image.Gray)
	if !ok {
		t.Fatalf("a picture taken out of a PDF is %T", picture)
	}
	return gray
}

func TestPicturesOfAPDFAreTakenOutHoweverTheyAreStored(t *testing.T) {
	const width, height = 120, 40
	page := grayPage(width, height)
	size := fmt.Sprintf("/Width %d /Height %d ", width, height)

	// The PNG predictors, a filter byte before every row: Sub, Up, Average and Paeth in turn.
	var filtered []byte
	previous := make([]byte, width)
	for y := 0; y < height; y++ {
		row := page.Pix[y*page.Stride : y*page.Stride+width]
		kind := byte(1 + y%4)
		filtered = append(filtered, kind)
		for x := 0; x < width; x++ {
			left, up, corner := 0, int(previous[x]), 0
			if x > 0 {
				left, corner = int(row[x-1]), int(previous[x-1])
			}
			guess := 0
			switch kind {
			case 1:
				guess = left
			case 2:
				guess = up
			case 3:
				guess = (left + up) / 2
			case 4:
				estimate := left + up - corner
				toLeft, toUp, toCorner := absolute(estimate-left), absolute(estimate-up), absolute(estimate-corner)
				switch {
				case toLeft <= toUp && toLeft <= toCorner:
					guess = left
				case toUp <= toCorner:
					guess = up
				default:
					guess = corner
				}
			}
			filtered = append(filtered, row[x]-byte(guess))
		}
		previous = row
	}
	// Colour, with the colour space kept in another object: three samples a point tell it.
	colour := make([]byte, 0, 3*width*height)
	for _, shade := range page.Pix {
		colour = append(colour, shade, shade, shade)
	}
	// Run lengths: every row as one literal run.
	var runs []byte
	for y := 0; y < height; y++ {
		runs = append(runs, byte(width-1))
		runs = append(runs, page.Pix[y*page.Stride:y*page.Stride+width]...)
	}
	runs = append(runs, 128)

	same := map[string][2][]byte{
		"samples as they are":             {[]byte(size + "/ColorSpace /DeviceGray /BitsPerComponent 8"), page.Pix},
		"Flate":                           {[]byte(size + "/ColorSpace /DeviceGray /BitsPerComponent 8 /Filter /FlateDecode"), deflated(page.Pix)},
		"Flate with the predictors":       {[]byte(size + "/ColorSpace /DeviceGray /BitsPerComponent 8 /Filter [/FlateDecode] /DecodeParms << /Predictor 15 /Colors 1 /BitsPerComponent 8 /Columns 120 >>"), deflated(filtered)},
		"colour with a profile elsewhere": {[]byte(size + "/ColorSpace 9 0 R /BitsPerComponent 8 /Filter /FlateDecode"), deflated(colour)},
		"run lengths":                     {[]byte(size + "/ColorSpace /DeviceGray /BitsPerComponent 8 /Filter /RunLengthDecode"), runs},
		"hexadecimal over Flate":          {[]byte(size + "/ColorSpace /DeviceGray /BitsPerComponent 8 /Filter [/ASCIIHexDecode /FlateDecode]"), []byte(fmt.Sprintf("%x>", deflated(page.Pix)))},
	}
	for name, picture := range same {
		found := pdfPictures(pdfOf("", picture), 10)
		if len(found) != 1 || found[0].ready() == nil {
			t.Errorf("%s: %d pictures found, or the one found cannot be taken out", name, len(found))
			continue
		}
		if got := decoded(t, found[0].ready()); !bytes.Equal(got.Pix, page.Pix) {
			t.Errorf("%s: the picture taken out is not the one put in", name)
		}
	}

	// One bit a point: black and white as a scanner stores text.
	bits := make([]byte, 0, height*((width+7)/8))
	for y := 0; y < height; y++ {
		row := make([]byte, (width+7)/8)
		for x := 0; x < width; x++ {
			if page.Pix[y*page.Stride+x] >= 128 {
				row[x/8] |= 0x80 >> (x % 8)
			}
		}
		bits = append(bits, row...)
	}
	found := pdfPictures(pdfOf("", [2][]byte{[]byte(size + "/ColorSpace /DeviceGray /BitsPerComponent 1 /Filter /FlateDecode"), deflated(bits)}), 10)
	if len(found) != 1 || found[0].ready() == nil {
		t.Fatalf("one bit a point: %d pictures", len(found))
	}
	for i, shade := range decoded(t, found[0].ready()).Pix {
		if want := page.Pix[i] >= 128; (shade == 255) != want || (shade != 0 && shade != 255) {
			t.Fatalf("one bit a point: point %d is %d", i, shade)
		}
	}

	// A JPEG is given as it is; what is not unpacked here is told as unread; an icon is no picture to read; and a
	// stream that is no image is not a picture at all.
	photo := drawn("ИИН "+iin, "")
	mixed := pdfPictures(pdfOf("text",
		[2][]byte{[]byte("/Width 1600 /Height 1200 /ColorSpace /DeviceRGB /BitsPerComponent 8 /Filter /DCTDecode"), photo},
		[2][]byte{[]byte("/Width 1600 /Height 1200 /ColorSpace /DeviceRGB /BitsPerComponent 8 /Filter /JPXDecode"), []byte("jp2 data")},
		[2][]byte{[]byte("/Width 2480 /Height 3508 /BitsPerComponent 1 /Filter /JBIG2Decode"), []byte("jbig2 data")},
		[2][]byte{[]byte("/Width 16 /Height 16 /ColorSpace /DeviceGray /BitsPerComponent 8 /Filter /FlateDecode"), deflated(make([]byte, 256))},
		[2][]byte{[]byte("/Width 1600 /Height 1200 /ColorSpace /DeviceGray /BitsPerComponent 8 /Filter /FlateDecode"), []byte("not deflated at all")},
	), 10)
	if len(mixed) != 4 || !bytes.Equal(mixed[0].ready(), photo) || mixed[1].ready() != nil || mixed[2].ready() != nil || mixed[3].ready() != nil {
		t.Fatalf("a JPEG, two unknown compressions, an icon and a broken stream: %d pictures", len(mixed))
	}
	if only := pdfPictures(pdfOf("text", [2][]byte{[]byte("/Width 1600 /Height 1200 /Filter /DCTDecode"), photo}, [2][]byte{[]byte("/Width 1600 /Height 1200 /Filter /DCTDecode"), photo}), 1); len(only) != 1 {
		t.Fatalf("more pictures than asked for: %d", len(only))
	}
}

func TestThePagesOfAScanAreReadOneByOne(t *testing.T) {
	// A TIFF of two pages as a scanner writes it: both pages are given, as PNG.
	made := func(pages []page) [][]byte {
		var out [][]byte
		for _, page := range pages {
			out = append(out, page())
		}
		return out
	}
	pages := made(pagesOf(sample(t, "two-pages.tif")))
	if len(pages) != 2 {
		t.Fatalf("%d pages of a TIFF of two", len(pages))
	}
	for i, page := range pages {
		if width, height, ok := pictureSize(page); !ok || width != 900 || height != 260 || !bytes.HasPrefix(page, []byte{0x89, 'P', 'N', 'G'}) {
			t.Errorf("page %d: %dx%d, a PNG: %v", i+1, width, height, bytes.HasPrefix(page, []byte{0x89, 'P', 'N', 'G'}))
		}
	}
	if bytes.Equal(pages[0], pages[1]) {
		t.Error("the second page is the first one again")
	}
	// A page in black and white with fax compression.
	fax := made(pagesOf(sample(t, "scan-g4.tif")))
	if len(fax) != 1 || !bytes.HasPrefix(fax[0], []byte{0x89, 'P', 'N', 'G'}) {
		t.Fatalf("a TIFF with fax compression: %d pages", len(fax))
	}
	// The same compression inside a PDF.
	inPDF := pdfPictures(sample(t, "scan-fax.pdf"), 10)
	if len(inPDF) != 1 || inPDF[0].ready() == nil {
		t.Fatalf("a PDF with fax compression: %d pictures", len(inPDF))
	}
	if got, want := decoded(t, inPDF[0].ready()), decoded(t, fax[0]); !bytes.Equal(got.Pix, want.Pix) {
		t.Error("the page of the PDF is not the page of the TIFF")
	}
	// What is no TIFF after all, a chain of directories that runs in a circle, a file cut short: no page is lost
	// and nothing breaks.
	short := []byte{'I', 'I', 0x2a, 0, 8, 0, 0, 0, 1, 0}
	if broken := made(pagesOf(short)); len(broken) != 1 || !bytes.Equal(broken[0], short) {
		t.Errorf("a TIFF cut short: %d pages", len(broken))
	}
	circle := []byte{'I', 'I', 0x2a, 0, 8, 0, 0, 0, 0, 0, 8, 0, 0, 0}
	if pages := made(pagesOf(circle)); len(pages) != 1 || !bytes.Equal(pages[0], circle) {
		t.Errorf("a TIFF whose directories run in a circle: %d pages", len(pages))
	}
	if other := made(pagesOf(drawn("x", "y"))); len(other) != 1 || !bytes.Equal(other[0], drawn("x", "y")) {
		t.Error("a JPEG is not given as it is")
	}
}

// With the readers of the tests (TestMain): a picture is «read» by what its bytes say.
func TestEveryPictureOfAFileIsRead(t *testing.T) {
	readers(t, true, true)
	photo, clean, broken := drawn("ИИН "+iin, ""), drawn("расписание", ""), drawn("!fail", "!fail")
	jpeg := func(data []byte) [2][]byte {
		return [2][]byte{[]byte("/Width 1600 /Height 1200 /ColorSpace /DeviceRGB /BitsPerComponent 8 /Filter /DCTDecode"), data}
	}
	letter := "Dear colleagues, please find the schedule of the lectures for the next week attached to this letter."

	// A PDF with text and a photo pasted into it: the photo is read all the same.
	expect(t, "a letter with a photo", pdfOf(letter, jpeg(photo)), "inspected", "", "pdf", "kz_iin")
	// A scan of many pages with the number on the last one.
	var scan [][2][]byte
	for i := 0; i < 30; i++ {
		scan = append(scan, jpeg(clean))
	}
	result := expect(t, "a scan of 31 pages", pdfOf("", append(scan, jpeg(photo))...), "inspected", "", "pdf", "kz_iin")
	if !result.OCR || result.Partial {
		t.Errorf("a scan read in full: %+v", result)
	}
	// A page nobody could read: the file was not looked at in full, whatever else it holds.
	unread := expect(t, "a letter with a picture nobody could read", pdfOf(letter, jpeg(clean), jpeg(broken)), "not_inspected", "unread_picture", "pdf")
	if !unread.Partial || unread.UnreadPictures != 1 {
		t.Errorf("an unread picture: %+v", unread)
	}
	expect(t, "a page stored as JPEG 2000", pdfOf(letter, [2][]byte{[]byte("/Width 1600 /Height 1200 /Filter /JPXDecode"), []byte("x")}), "not_inspected", "unread_picture", "pdf")
	// What was found is found, read in full or not.
	found := expect(t, "a number beside a picture nobody could read", pdfOf(letter, jpeg(photo), jpeg(broken)), "inspected", "", "pdf", "kz_iin")
	if !found.Partial || found.UnreadPictures != 1 {
		t.Errorf("a finding beside an unread picture: %+v", found)
	}
	// An icon is nothing to read, and a PDF with one is a PDF read through.
	expect(t, "a letter with an icon", pdfOf(letter, [2][]byte{[]byte("/Width 16 /Height 16 /ColorSpace /DeviceGray /BitsPerComponent 8"), make([]byte, 256)}), "inspected", "", "pdf")

	// A Word document: a small cut of a screen is read (its size in bytes says nothing), a bullet is not.
	word := func(pictures ...[2]any) []byte {
		entries := [][2]any{{"[Content_Types].xml", []byte(`<Types/>`)}, {"word/document.xml", []byte(`<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"><w:body><w:p><w:r><w:t>Расписание занятий</w:t></w:r></w:p></w:body></w:document>`)}}
		return zipOf(t, append(entries, pictures...)...)
	}
	expect(t, "a small picture in a document", word([2]any{"word/media/image1.jpeg", photo}), "inspected", "", "docx", "kz_iin")
	var bullet bytes.Buffer
	if err := png.Encode(&bullet, grayPage(12, 12)); err != nil {
		t.Fatal(err)
	}
	expect(t, "a bullet in a document", word([2]any{"word/media/image1.png", bullet.Bytes()}), "inspected", "", "docx")
	expect(t, "a picture in a document nobody could read", word([2]any{"word/media/image1.jpeg", broken}), "not_inspected", "unread_picture", "docx")
	heic := append([]byte{0, 0, 0, 0x18, 'f', 't', 'y', 'p', 'h', 'e', 'i', 'c'}, []byte("!fail\x00!fail")...)
	if Detect(heic) != "picture" {
		t.Fatalf("a photo of a phone (HEIC) is told as %s", Detect(heic))
	}
	// Twelve pictures in a document, the number on the last one: all are read, a few at a time.
	var many [][2]any
	for i := 0; i < 11; i++ {
		many = append(many, [2]any{fmt.Sprintf("word/media/image%02d.jpeg", i), clean})
	}
	expect(t, "a dozen pictures in a document", word(append(many, [2]any{"word/media/image99.jpeg", photo})...), "inspected", "", "docx", "kz_iin")

	// Without a reader of text nothing with a picture passes as read: the document has text, and a picture nobody
	// looked at.
	readers(t, false, false)
	expect(t, "a document with a picture and no reader", word([2]any{"word/media/image1.jpeg", photo}), "not_inspected", "ocr_unavailable", "docx")
	expect(t, "a letter with a photo and no reader", pdfOf(letter, jpeg(photo)), "not_inspected", "ocr_unavailable", "pdf")
	expect(t, "a letter without pictures and no reader", pdfOf(letter), "inspected", "", "pdf")
}

func TestPicturesLeftWhenTheTimeIsOutAreToldAsUnread(t *testing.T) {
	readers(t, true, false)
	clean := drawn("расписание", "")
	var scan [][2][]byte
	for i := 0; i < 8; i++ {
		scan = append(scan, [2][]byte{[]byte("/Width 1600 /Height 1200 /Filter /DCTDecode"), clean})
	}
	// No time for pictures at all: every page stays unread.
	r := newReader(Limits{Deadline: 5 * time.Second, ReadingTime: 500 * time.Millisecond})
	r.format = "pdf"
	r.read(pdfOf("", scan...), "pdf", 0, false)
	if result := r.result(); result.Status != "not_inspected" || result.Reason != "unread_picture" || result.UnreadPictures != 8 || !result.Partial {
		t.Fatalf("a scan with no time for its pages: %+v", result)
	}
	// More pictures than are ever read in one file.
	var endless [][2][]byte
	for i := 0; i < maxPictures+5; i++ {
		endless = append(endless, [2][]byte{[]byte("/Width 1600 /Height 1200 /Filter /DCTDecode"), clean})
	}
	r = newReader(Limits{Deadline: time.Minute, ReadingTime: time.Minute})
	r.format = "pdf"
	r.read(pdfOf("", endless...), "pdf", 0, false)
	if result := r.result(); result.Reason != "unread_picture" || result.UnreadPictures == 0 || r.pictures != maxPictures {
		t.Fatalf("more pictures than are read: %d read, %+v", r.pictures, result)
	}
}

func TestLookAlikeSignsInNumbersAreMended(t *testing.T) {
	for text, want := range map[string]string{
		"41111111111111]]":            "41111111111111]]\n4111111111111111",
		"ИИН 9005153000I8, копия":     "ИИН 9005153000I8, копия\n900515300018",
		"ЖСН 9OO515300018":            "ЖСН 9OO515300018\n900515300018",
		"счёт З81234567890":           "счёт З81234567890\n381234567890",
		"ИИК KZ86125KZT5004100100":    "ИИК KZ86125KZT5004100100",
		"ИИН 900515300018":            "ИИН 900515300018",
		"приказ № 123-ОД от 01.02":    "приказ № 123-ОД от 01.02",
		"Solo, Bob, Ill, 2024г.":      "Solo, Bob, Ill, 2024г.",
		"короткое 1234I5":             "короткое 1234I5",
		"IIIIIIII12345678":            "IIIIIIII12345678",
		"":                            "",
	} {
		if got := mendDigits(text); got != want {
			t.Errorf("%q: %q, want %q", text, got, want)
		}
	}
	// A card a reader misread is a card after all, and an ИИН too.
	readers(t, true, false)
	expect(t, "a card with two digits misread", drawn("Карта\n4111 1111 1111 11]]\nсрок 12/28", ""), "inspected", "", "picture", "payment_card")
	expect(t, "an ИИН with a letter for a digit", drawn("ИИН 9005 1530 00I8", ""), "inspected", "", "picture", "kz_iin")
}

// The same with the real readers, where Tesseract is installed (the server image, a computer with the agent built:
// DLP_TESSERACT=agent\dist\ocr\tesseract.exe, TESSDATA_PREFIX=agent\dist\ocr\tessdata); skipped elsewhere.
func TestScansAreReadByTesseract(t *testing.T) {
	engine := findOCR()
	if engine == nil || engine.program == "" || !strings.Contains(engine.languages, "eng") {
		t.Skip("Tesseract is not installed here")
	}
	expect(t, "two-pages.tif", sample(t, "two-pages.tif"), "inspected", "", "picture", "kz_iin")
	expect(t, "scan-g4.tif", sample(t, "scan-g4.tif"), "inspected", "", "picture", "kz_iin")
	expect(t, "scan-fax.pdf", sample(t, "scan-fax.pdf"), "inspected", "", "pdf", "kz_iin")
	// The second page of the TIFF as a PDF page stored under Flate, in a letter that has text of its own.
	page := decoded(t, pagesOf(sample(t, "two-pages.tif"))[1]())
	stored := [2][]byte{[]byte(fmt.Sprintf("/Width %d /Height %d /ColorSpace /DeviceGray /BitsPerComponent 8 /Filter /FlateDecode", page.Rect.Dx(), page.Rect.Dy())), deflated(page.Pix)}
	expect(t, "a letter with a scanned page", pdfOf("Dear colleagues, please find the schedule of the lectures for the next week attached.", stored), "inspected", "", "pdf", "kz_iin")
	// The same page pasted into a Word document as a TIFF of two pages.
	expect(t, "a scan of two pages in a document", zipOf(t,
		[2]any{"[Content_Types].xml", []byte(`<Types/>`)},
		[2]any{"word/document.xml", []byte(`<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"><w:body/></w:document>`)},
		[2]any{"word/media/image1.tif", sample(t, "two-pages.tif")}), "inspected", "", "docx", "kz_iin")
}
