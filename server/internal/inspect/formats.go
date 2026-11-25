package inspect

import (
	"archive/zip"
	"bytes"
	"encoding/binary"
	"encoding/xml"
	"errors"
	"io"
	"strings"
	"unicode/utf16"
	"unicode/utf8"

	"github.com/ledongthuc/pdf"
	"golang.org/x/text/encoding/charmap"
)

var oleSignature = []byte{0xd0, 0xcf, 0x11, 0xe0, 0xa1, 0xb1, 0x1a, 0xe1}

// Detect tells the type of a file by its bytes: pdf, docx, xlsx, pptx, odt, ods, odp, rtf, picture, text, the
// archives zip, rar, 7z, tar, gzip, bzip2, xz, ms_office_97, ms_office_encrypted (a Word, Excel or PowerPoint file
// with a password), program, unknown.
func Detect(data []byte) string {
	return detect(headOf(data), bytes.NewReader(data), int64(len(data)))
}

// headOf gives the beginning of a file: what its type and its key containers are told by.
func headOf(data []byte) []byte {
	if len(data) > 64<<10 {
		return data[:64<<10]
	}
	return data
}

// detect tells the type of a file by its beginning. A ZIP and an Office 97 container are opened to tell a document
// from an archive and a document with a password from one without: for that the whole file is at hand, in memory
// or on disk.
func detect(head []byte, whole io.ReaderAt, size int64) string {
	first := head
	if len(first) > 1024 {
		first = first[:1024]
	}
	switch {
	case len(head) == 0:
		return "unknown"
	case bytes.Contains(first, []byte("%PDF-")):
		return "pdf"
	case bytes.HasPrefix(head, []byte("PK\x03\x04")), bytes.HasPrefix(head, []byte("PK\x05\x06")), bytes.HasPrefix(head, []byte("PK\x07\x08")):
		return zipKind(whole, size)
	case bytes.HasPrefix(head, []byte("Rar!\x1a\x07")):
		return "rar"
	case bytes.HasPrefix(head, []byte{0x37, 0x7a, 0xbc, 0xaf, 0x27, 0x1c}):
		return "7z"
	case bytes.HasPrefix(head, []byte{0x1f, 0x8b}):
		return "gzip"
	case bytes.HasPrefix(head, []byte("BZh")) && len(head) > 3 && head[3] >= '1' && head[3] <= '9':
		return "bzip2"
	case bytes.HasPrefix(head, []byte{0xfd, '7', 'z', 'X', 'Z', 0}):
		return "xz"
	case len(head) > 262 && string(head[257:262]) == "ustar":
		return "tar"
	case bytes.HasPrefix(head, []byte(`{\rtf`)):
		return "rtf"
	case bytes.HasPrefix(head, oleSignature):
		if officeEncrypted(head, whole, size) {
			return "ms_office_encrypted"
		}
		return "ms_office_97"
	case isPicture(head):
		return "picture"
	case bytes.HasPrefix(head, []byte("MZ")), bytes.HasPrefix(head, []byte("\x7fELF")):
		return "program"
	case looksLikeText(head):
		return "text"
	}
	return "unknown"
}

func zipKind(whole io.ReaderAt, size int64) string {
	archive, err := zip.NewReader(whole, size)
	if err != nil && !errors.Is(err, zip.ErrInsecurePath) {
		return "zip"
	}
	names := map[string]bool{}
	prefixes := map[string]bool{}
	for i, file := range archive.File {
		if i > 5000 {
			break
		}
		names[file.Name] = true
		if slash := strings.IndexByte(file.Name, '/'); slash > 0 {
			prefixes[file.Name[:slash+1]] = true
		}
	}
	if names["[Content_Types].xml"] {
		switch {
		case prefixes["word/"]:
			return "docx"
		case prefixes["xl/"]:
			return "xlsx"
		case prefixes["ppt/"]:
			return "pptx"
		}
	}
	for _, file := range archive.File {
		if file.Name != "mimetype" || file.UncompressedSize64 > 200 {
			continue
		}
		stream, err := file.Open()
		if err != nil {
			break
		}
		kind, _ := io.ReadAll(io.LimitReader(stream, 200))
		stream.Close()
		switch value := strings.TrimSpace(string(kind)); {
		case strings.HasPrefix(value, "application/vnd.oasis.opendocument.text"):
			return "odt"
		case strings.HasPrefix(value, "application/vnd.oasis.opendocument.spreadsheet"):
			return "ods"
		case strings.HasPrefix(value, "application/vnd.oasis.opendocument.presentation"):
			return "odp"
		}
	}
	return "zip"
}

// officeEncrypted: a password-protected Word, Excel or PowerPoint file (2007 and later) is an Office 97 container
// holding an «EncryptedPackage» stream; its name is in the directory, whose first sector the header names.
func officeEncrypted(head []byte, whole io.ReaderAt, size int64) bool {
	if len(head) < 512 {
		return false
	}
	sectorSize := 1 << binary.LittleEndian.Uint16(head[0x1e:])
	first := binary.LittleEndian.Uint32(head[0x30:])
	if sectorSize < 512 || sectorSize > 4096 || first >= 0xfffffffa {
		return false
	}
	offset := (int64(first) + 1) * int64(sectorSize)
	if offset >= size {
		return false
	}
	directory := make([]byte, min(int64(sectorSize)*4, size-offset))
	read, _ := whole.ReadAt(directory, offset)
	name := make([]byte, 0, 32)
	for _, r := range "EncryptedPackage" {
		name = append(name, byte(r), 0)
	}
	return bytes.Contains(directory[:read], name)
}

// isPicture tells a picture by its first bytes: the formats the readers of text take (JPEG, PNG, GIF, BMP, TIFF,
// WebP) and those a phone or a scanner also stores and no reader here may know (HEIC and AVIF, JPEG 2000, JPEG XL,
// DjVu). The second kind is a picture all the same: when no reader can open it, the file is told as not read
// (unread_picture) and not as a file of an unknown kind nobody had to look at.
func isPicture(head []byte) bool {
	if len(head) >= 12 && string(head[4:8]) == "ftyp" {
		switch string(head[8:12]) {
		case "heic", "heix", "hevc", "hevx", "heim", "heis", "mif1", "msf1", "avif", "avis":
			return true
		}
	}
	return bytes.HasPrefix(head, []byte{0, 0, 0, 0x0c, 'j', 'P', ' ', ' ', 0x0d, 0x0a, 0x87, 0x0a}) ||
		bytes.HasPrefix(head, []byte{0xff, 0x4f, 0xff, 0x51}) ||
		bytes.HasPrefix(head, []byte{0xff, 0x0a}) ||
		bytes.HasPrefix(head, []byte{0, 0, 0, 0x0c, 'J', 'X', 'L', ' ', 0x0d, 0x0a, 0x87, 0x0a}) ||
		bytes.HasPrefix(head, []byte("AT&TFORM")) ||
		bytes.HasPrefix(head, []byte{0xff, 0xd8, 0xff}) ||
		bytes.HasPrefix(head, []byte{0x89, 'P', 'N', 'G'}) ||
		bytes.HasPrefix(head, []byte("GIF8")) ||
		(bytes.HasPrefix(head, []byte("BM")) && len(head) > 14) ||
		bytes.HasPrefix(head, []byte{'I', 'I', 0x2a, 0}) ||
		bytes.HasPrefix(head, []byte{'M', 'M', 0, 0x2a}) ||
		(len(head) >= 12 && bytes.HasPrefix(head, []byte("RIFF")) && string(head[8:12]) == "WEBP")
}

// looksLikeText: text has no signature — no zero bytes and next to no control characters (UTF-16 has a byte order mark).
func looksLikeText(head []byte) bool {
	if bytes.HasPrefix(head, []byte{0xef, 0xbb, 0xbf}) || bytes.HasPrefix(head, []byte{0xff, 0xfe}) || bytes.HasPrefix(head, []byte{0xfe, 0xff}) {
		return true
	}
	control := 0
	for _, b := range head {
		if b == 0 {
			return false
		}
		if (b < 0x20 && b != '\t' && b != '\n' && b != '\r' && b != 0x0c) || b == 0x7f {
			control++
		}
	}
	return control*100 <= len(head)
}

// DecodeText reads a text file: UTF-8 or UTF-16 by the byte order mark, otherwise UTF-8 when it is valid, otherwise
// the Cyrillic code page of Windows (1251), in which most older files of Kazakhstan are written. cut: the data is the
// beginning of a longer file, so the last letter may be incomplete.
func DecodeText(data []byte, cut bool) string {
	switch {
	case bytes.HasPrefix(data, []byte{0xef, 0xbb, 0xbf}):
		return strings.ToValidUTF8(string(data[3:]), "")
	case bytes.HasPrefix(data, []byte{0xff, 0xfe}), bytes.HasPrefix(data, []byte{0xfe, 0xff}):
		order := binary.ByteOrder(binary.LittleEndian)
		if data[0] == 0xfe {
			order = binary.BigEndian
		}
		units := make([]uint16, 0, len(data)/2)
		for i := 2; i+1 < len(data); i += 2 {
			units = append(units, order.Uint16(data[i:]))
		}
		return string(utf16.Decode(units))
	}
	body := data
	if cut {
		at := len(body) - 1
		for at >= 0 && at > len(body)-4 && body[at]&0xc0 == 0x80 {
			at--
		}
		if at >= 0 && body[at] >= 0xc0 {
			body = body[:at]
		}
	}
	if utf8.Valid(body) {
		return string(body)
	}
	decoded, err := charmap.Windows1251.NewDecoder().Bytes(data)
	if err != nil {
		return strings.ToValidUTF8(string(data), "")
	}
	return string(decoded)
}

// xmlText collects the character data of an XML part; a document type definition is refused (no entity expansion).
func xmlText(out *strings.Builder, blob []byte, limit int) error {
	if bytes.Contains(blob, []byte("<!DOCTYPE")) || bytes.Contains(blob, []byte("<!ENTITY")) {
		return errors.New("DTD запрещён")
	}
	decoder := xml.NewDecoder(bytes.NewReader(blob))
	for out.Len() < 4*limit {
		token, err := decoder.Token()
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return err
		}
		if chars, ok := token.(xml.CharData); ok {
			out.Write(chars)
			out.WriteByte(' ')
		}
	}
	return nil
}

func zipPart(file *zip.File, limit int64) ([]byte, error) {
	stream, err := file.Open()
	if err != nil {
		return nil, err
	}
	defer stream.Close()
	blob, err := io.ReadAll(io.LimitReader(stream, limit+1))
	if err == nil && int64(len(blob)) > limit {
		err = errors.New("limit")
	}
	return blob, err
}

func (r *reader) readOffice(data []byte) {
	archive, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil && !errors.Is(err, zip.ErrInsecurePath) {
		r.damaged++
		return
	}
	var total uint64
	for _, entry := range archive.File {
		if strings.HasSuffix(entry.Name, ".xml") {
			total += entry.UncompressedSize64
		}
	}
	if len(archive.File) > 5000 || total > 32<<20 {
		r.skip("archive_limit")
		return
	}
	var out strings.Builder
	for _, entry := range archive.File {
		name := entry.Name
		if !strings.HasSuffix(name, ".xml") || !(strings.HasPrefix(name, "word/") || strings.HasPrefix(name, "xl/") || strings.HasPrefix(name, "ppt/slides/") || strings.HasPrefix(name, "ppt/notesSlides/")) {
			continue
		}
		blob, err := zipPart(entry, 16<<20)
		if err == nil {
			err = xmlText(&out, blob, maxDocumentRunes)
		}
		if err != nil {
			r.damaged++
			return
		}
	}
	// Pictures pasted into the document: a photo of an identity card in a letter or a statement.
	r.embeddedPictures(archive, "/media/", &out)
	r.addText(out.String())
	r.documents++
}

func (r *reader) readOpenDocument(data []byte) {
	archive, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil && !errors.Is(err, zip.ErrInsecurePath) {
		r.damaged++
		return
	}
	var out strings.Builder
	for _, entry := range archive.File {
		if entry.Name != "content.xml" && entry.Name != "styles.xml" {
			continue
		}
		blob, err := zipPart(entry, 32<<20)
		if err == nil {
			err = xmlText(&out, blob, maxDocumentRunes)
		}
		if err != nil {
			r.damaged++
			return
		}
	}
	r.embeddedPictures(archive, "Pictures/", &out)
	r.addText(out.String())
	r.documents++
}

// embeddedPictures reads the pictures pasted into a document, all of them: a bullet or an icon is told from a
// picture that may carry text by its size in points, not in bytes — a cut of a screen with one line of text is a
// small file.
func (r *reader) embeddedPictures(archive *zip.Reader, folder string, out *strings.Builder) {
	var candidates []*zip.File
	for _, entry := range archive.File {
		if strings.Contains(strings.ToLower(entry.Name), strings.ToLower(folder)) && entry.UncompressedSize64 > 0 {
			candidates = append(candidates, entry)
		}
	}
	// The largest first: a photo of a document rather than a logo, should the time run out.
	for i := 1; i < len(candidates); i++ {
		for j := i; j > 0 && candidates[j].UncompressedSize64 > candidates[j-1].UncompressedSize64; j-- {
			candidates[j], candidates[j-1] = candidates[j-1], candidates[j]
		}
	}
	var pages []page
	held := 0
	for _, entry := range candidates {
		// The pictures of one document are held in memory together, up to the size of the largest document.
		if entry.UncompressedSize64 > MaxDocumentBytes || held+int(entry.UncompressedSize64) > MaxDocumentBytes {
			r.unreadPictures++
			continue
		}
		blob, err := zipPart(entry, MaxDocumentBytes)
		if err != nil || !isPicture(blob) {
			continue
		}
		if width, height, known := pictureSize(blob); known && !worthReading(width, height) {
			continue
		}
		held += len(blob)
		pages = append(pages, pagesOf(blob)...)
	}
	if text := r.readPages(pages); text != "" {
		out.WriteString("\n" + text + "\n")
	}
}

func (r *reader) readPDF(data []byte) {
	document, err := pdf.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		if strings.Contains(strings.ToLower(err.Error()), "encrypt") || strings.Contains(strings.ToLower(err.Error()), "password") {
			r.encrypted++
		} else {
			r.damaged++
		}
		return
	}
	pages := document.NumPage()
	if pages > 300 {
		r.skip("page_limit")
		return
	}
	var out strings.Builder
	for number := 1; number <= pages && !r.late(); number++ {
		page := document.Page(number)
		if page.V.IsNull() {
			continue
		}
		content, err := page.GetPlainText(nil)
		if err != nil {
			continue
		}
		out.WriteString(content)
		out.WriteString("\n")
		if out.Len() > 4*maxDocumentRunes {
			break
		}
	}
	// The pictures of the file are read too, whether it has text or not: a page a scanner or a phone stored as a
	// picture, a photo of a document pasted into a letter.
	var pictures []page
	for _, picture := range pdfPictures(data, maxPictures+1) {
		pictures = append(pictures, picture.ready)
	}
	if text := r.readPages(pictures); text != "" {
		out.WriteString("\n" + text + "\n")
	}
	r.addText(out.String())
	r.documents++
}
