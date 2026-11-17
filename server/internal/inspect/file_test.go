package inspect

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"io"
	"math/rand"
	"reflect"
	"strings"
	"testing"
	"time"
)

// A file on disk is read as the parser of the Windows agent read it (agent-windows/DocumentReader.cs, ReadFile):
// these tests hold what that parser did for files larger than a document held in memory.

func onDisk(t *testing.T, name string, source io.ReaderAt, size int64, status, reason, format string, found ...string) Result {
	t.Helper()
	result, err := File(source, size, ServerLimits, nil)
	if err != nil {
		t.Fatalf("%s: %v", name, err)
	}
	got := counts(result)
	ok := result.Status == status && result.Reason == reason && (format == "" || result.Format == format)
	for _, id := range found {
		ok = ok && got[id] > 0
	}
	if !ok {
		t.Fatalf("%s: expected %s/%s/%s with %v, got %s/%s/%s with %v", name, status, reason, format, found, result.Status, result.Reason, result.Format, got)
	}
	return result
}

func fromDisk(t *testing.T, name string, data []byte, status, reason, format string, found ...string) Result {
	t.Helper()
	return onDisk(t, name, bytes.NewReader(data), int64(len(data)), status, reason, format, found...)
}

// storedZip makes a ZIP whose members are not compressed, so that the archive is as large as what it holds.
func storedZip(t *testing.T, entries ...[2]any) []byte {
	t.Helper()
	var out bytes.Buffer
	archive := zip.NewWriter(&out)
	for _, entry := range entries {
		writer, err := archive.CreateHeader(&zip.FileHeader{Name: entry[0].(string), Method: zip.Store})
		if err != nil {
			t.Fatal(err)
		}
		writer.Write(entry[1].([]byte))
	}
	archive.Close()
	return out.Bytes()
}

// noise is content of no known type that does not compress: a video, a disk image.
func noise(seed int64, size int) []byte {
	data := make([]byte, size)
	rand.New(rand.NewSource(seed)).Read(data)
	copy(data, "\x00\x01\x02\x03")
	return data
}

// sparse is a file of a given size of which only the beginning is written.
type sparse struct {
	head []byte
	size int64
}

func (s sparse) ReadAt(p []byte, offset int64) (int, error) {
	if offset >= s.size {
		return 0, io.EOF
	}
	n := int(min(int64(len(p)), s.size-offset))
	clear(p[:n])
	if offset < int64(len(s.head)) {
		copy(p[:n], s.head[offset:])
	}
	if n < len(p) {
		return n, io.EOF
	}
	return n, nil
}

var pfxHead = []byte{0x30, 0x82, 0x0a, 0x10, 0x02, 0x01, 0x03, 0x30, 0x82, 0x09, 0xd6, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x01, 0xa0, 0x82, 0x09, 0xc7}

// What is read from the disk and what is read from memory is the same file: the answers are the same.
func TestFileOnDiskAnswersAsFileInMemory(t *testing.T) {
	word := docx(t, "Заявление. ИИН "+iin+".")
	deep := []byte("ИИН " + iin)
	for level := 0; level < 7; level++ {
		deep = zipOf(t, [2]any{"level.zip", deep})
	}
	samples := map[string][]byte{
		"documents.zip":   zipOf(t, [2]any{"заявление.docx", word}, [2]any{"readme.txt", []byte("Обычный текст.")}),
		"nested.tar.gz":   tarGz(t, [2]any{"inner.zip", zipOf(t, [2]any{"карта.odt", odt(t, "Номер карты 4111 1111 1111 1111, ИИН "+iin)})}, [2]any{"clean.txt", []byte("ничего")}),
		"locked.zip":      zipOf(t, [2]any{"locked.zip", sample(t, "encrypted-zipcrypto.zip")}, [2]any{"заявление.docx", word}),
		"deep.zip":        deep,
		"заявление.docx":  word,
		"договор.docx":    encryptedOffice(),
		"text.txt":        []byte("Паспорт N12345678, конфиденциально"),
		"program.exe":     append([]byte("MZ\x90\x00"), make([]byte, 4092)...),
		"key.pfx":         append(append([]byte{}, pfxHead...), make([]byte, 2000)...),
		"empty":           {},
		"not-a-zip.zip":   []byte("PK\x03\x04 and nothing of an archive after it"),
		"not-an-ole.docx": append(append([]byte{}, oleSignature...), make([]byte, 100)...),
	}
	for _, name := range []string{"plain.rar", "solid.rar", "plain.7z", "encrypted-files.rar", "encrypted-headers.rar", "encrypted-files.7z", "encrypted-headers.7z", "encrypted-zipcrypto.zip", "encrypted-aes.zip"} {
		samples[name] = sample(t, name)
	}
	for name, data := range samples {
		disk, err := File(bytes.NewReader(data), int64(len(data)), ServerLimits, nil)
		if memory := Inspect(data); err != nil || !reflect.DeepEqual(disk, memory) {
			t.Errorf("%s: on disk %+v (%v), in memory %+v", name, disk, err, memory)
		}
	}
}

// A text file of any size is read by its beginning: a large export of a database is found by its head.
func TestLargeTextIsReadByItsBeginning(t *testing.T) {
	line := []byte("Студент Образцов, ИИН " + iin + ", тел. +7 701 123 45 67\n")
	export := bytes.Repeat(line, 60<<20/len(line)+1)[:60<<20]
	result := fromDisk(t, "a text of 60 MiB", export, "inspected", "", "text", "kz_iin", "kz_phone")
	if got := counts(result); got["kz_iin"] != 1 || result.Partial || !strings.Contains(result.Text, iin) {
		t.Fatalf("a large text: %v, partial %v", got, result.Partial)
	}
	// What stands past the beginning is not searched; the parser of the Windows agent called such a file inspected.
	// The beginning ends inside a letter here: the half of a letter is dropped, not taken for another code page.
	late := append([]byte("a"), bytes.Repeat([]byte("я"), maxTextBytes/2)...)
	late = append(late, line...)
	clean := fromDisk(t, "a number past the beginning", late, "inspected", "", "text")
	if len(clean.Classifications) != 0 || clean.Partial {
		t.Fatalf("a number past the beginning of a large text was found: %v", counts(clean))
	}
	if strings.Contains(clean.Text, "СЏ") || !strings.HasPrefix(clean.Text, "aяяя") {
		t.Fatalf("a text cut inside a letter was read in another code page: %q", clean.Text[:21])
	}
}

// An archive on disk is read member by member and may be larger than a document: up to MaxArchiveBytes.
func TestLargeArchiveIsReadFromDisk(t *testing.T) {
	word := docx(t, "Заявление. ИИН "+iin+".")
	video, image := noise(1, 14<<20), noise(2, 14<<20)

	archive := storedZip(t, [2]any{"video.mp4", video}, [2]any{"disk.img", image}, [2]any{"заявление.docx", word})
	if len(archive) <= MaxDocumentBytes {
		t.Fatalf("the sample is only %d bytes", len(archive))
	}
	result := fromDisk(t, "a ZIP of 28 MiB", archive, "inspected", "", "zip", "kz_iin")
	if result.Documents != 1 || result.Members != 3 || result.Partial {
		t.Fatalf("a large ZIP: %+v", result)
	}

	// A member larger than a document is left out and said so; what stands beside it is found.
	huge := storedZip(t, [2]any{"video.mp4", noise(3, MaxDocumentBytes+1)}, [2]any{"заявление.docx", word})
	result = fromDisk(t, "a ZIP with a member of 25 MiB", huge, "inspected", "", "zip", "kz_iin")
	if !result.Partial || result.UnreadLimit != 1 || result.Limit != "size_limit" || result.Documents != 1 {
		t.Fatalf("a member larger than a document: %+v", result)
	}
	fromDisk(t, "a ZIP with nothing but such a member", storedZip(t, [2]any{"video.mp4", noise(3, MaxDocumentBytes+1)}), "not_inspected", "size_limit", "zip")

	// A tar archive is read as a stream.
	var plain bytes.Buffer
	writer := tar.NewWriter(&plain)
	for _, entry := range [][2]any{{"video.mp4", video}, {"disk.img", image}, {"notes.txt", []byte("ИИН " + iin + ", конфиденциально")}} {
		data := entry[1].([]byte)
		writer.WriteHeader(&tar.Header{Name: entry[0].(string), Mode: 0o600, Size: int64(len(data)), Typeflag: tar.TypeReg})
		writer.Write(data)
	}
	writer.Close()
	result = fromDisk(t, "a tar of 28 MiB", plain.Bytes(), "inspected", "", "tar", "kz_iin", "confidential_marker")
	if result.Documents != 1 || result.Members != 3 || result.Partial {
		t.Fatalf("a large tar: %+v", result)
	}

	// A single compressed stream is one member: larger than a document, it is not read (as the Windows parser).
	var packed bytes.Buffer
	compressor := gzip.NewWriter(&packed)
	compressor.Write(make([]byte, MaxDocumentBytes+1))
	compressor.Close()
	fromDisk(t, "a gzip of 25 MiB of zeros", packed.Bytes(), "not_inspected", "size_limit", "gzip")

	// An archive larger than the largest archive is not opened at all; one of just that size is.
	onDisk(t, "a ZIP of more than 512 MiB", sparse{head: []byte("PK\x03\x04"), size: MaxArchiveBytes + 1}, MaxArchiveBytes+1, "not_inspected", "size_limit", "zip")
	onDisk(t, "a damaged ZIP of 512 MiB", sparse{head: []byte("PK\x03\x04"), size: MaxArchiveBytes}, MaxArchiveBytes, "not_inspected", "damaged", "zip")
}

// A key container is known by the beginning of a file of any size; any other large file that is neither a text
// nor an archive is not read.
func TestLargeFilesThatAreNotRead(t *testing.T) {
	size := int64(MaxDocumentBytes + 1)
	key := onDisk(t, "a key container of 25 MiB", sparse{head: pfxHead, size: size}, size, "inspected", "", "unknown", "eds_key")
	if len(key.KeyContainers) != 1 || key.KeyContainers[0] != "pkcs12" || !key.Partial || key.Limit != "size_limit" || key.UnreadLimit != 1 {
		t.Fatalf("a large key container: %+v", key)
	}
	onDisk(t, "a program of 25 MiB", sparse{head: []byte("MZ\x90\x00"), size: size}, size, "not_inspected", "size_limit", "program")
	onDisk(t, "a PDF of 25 MiB", sparse{head: []byte("%PDF-1.7\n"), size: size}, size, "not_inspected", "size_limit", "pdf")
	onDisk(t, "a picture of 25 MiB", sparse{head: []byte{0xff, 0xd8, 0xff, 0xe0}, size: size}, size, "not_inspected", "size_limit", "picture")
	word := storedZip(t,
		[2]any{"[Content_Types].xml", []byte(`<Types/>`)},
		[2]any{"word/document.xml", []byte(`<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"><w:body/></w:document>`)},
		[2]any{"word/media/video.mp4", noise(4, MaxDocumentBytes)})
	fromDisk(t, "a Word document of 25 MiB", word, "not_inspected", "size_limit", "docx")
	// Just at the size of a document it is read.
	onDisk(t, "a program of the largest size read", sparse{head: []byte("MZ\x90\x00"), size: MaxDocumentBytes}, MaxDocumentBytes, "not_inspected", "unsupported_format", "program")
}

// The reader ends its work by its deadline and says how far it came; the caller is told what is known after
// every member, so that it can answer in time whatever the reader is busy with.
func TestReaderEndsItsWorkByItsDeadline(t *testing.T) {
	if ServerLimits != (Limits{Deadline: 12 * time.Second, ReadingTime: 10 * time.Second}) {
		t.Fatalf("the times of the server changed: %+v", ServerLimits)
	}
	heavy := []byte(strings.Repeat("Запись журнала: заявление принято, сумма 4500 тг, отдел кадров.\n", 5000))
	entries := [][2]any{{"first.txt", []byte("ИИН " + iin)}}
	for range 60 {
		entries = append(entries, [2]any{"journal.txt", heavy})
	}
	archive := zipOf(t, entries...)

	var reports []Result
	started := time.Now()
	result, err := File(bytes.NewReader(archive), int64(len(archive)), Limits{Deadline: 300 * time.Millisecond, ReadingTime: 250 * time.Millisecond}, func(soFar Result) {
		reports = append(reports, soFar)
	})
	if err != nil {
		t.Fatal(err)
	}
	if took := time.Since(started); took > 6*time.Second {
		t.Fatalf("the reader worked for %s past a deadline of 300 ms", took)
	}
	if got := counts(result); result.Status != "inspected" || got["kz_iin"] != 1 || !result.Partial || result.Limit != "time_limit" || result.UnreadLimit != 1 ||
		result.Documents < 1 || result.Documents > 60 {
		t.Fatalf("a reading out of time: %+v", result)
	}
	// Before the first member nothing is known but the type; after it, what it held.
	if len(reports) != result.Documents+1 {
		t.Fatalf("%d reports for %d documents", len(reports), result.Documents)
	}
	if first := reports[0]; first.Status != "not_inspected" || first.Reason != "time_limit" || first.Format != "zip" || !first.Partial {
		t.Fatalf("the report before the first member: %+v", first)
	}
	for i, report := range reports[1:] {
		if got := counts(report); report.Status != "inspected" || got["kz_iin"] != 1 || !report.Partial || report.Limit != "time_limit" || report.UnreadLimit != 1 || report.Documents != i+1 {
			t.Fatalf("report %d: %+v", i+1, report)
		}
	}

	// With time enough every member is read and nothing is called partial; the reports still say «if stopped here».
	small := zipOf(t, entries[0], [2]any{"a.txt", []byte("один")}, [2]any{"b.txt", []byte("два")}, [2]any{"c.txt", []byte("три")})
	reports = nil
	result, _ = File(bytes.NewReader(small), int64(len(small)), Limits{Deadline: time.Minute, ReadingTime: time.Minute}, func(soFar Result) {
		reports = append(reports, soFar)
	})
	if result.Partial || result.Documents != 4 || len(reports) != 5 || !reports[4].Partial {
		t.Fatalf("a reading with time enough: %d documents, partial %v, %d reports", result.Documents, result.Partial, len(reports))
	}
}
