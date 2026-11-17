package inspect

import (
	"errors"
	"io"

	"universitydlp/internal/core"
)

// MaxArchiveBytes is the largest archive on disk that is opened. An archive on disk is read member by member and
// never held whole, so it may be larger than a single document.
const MaxArchiveBytes = 512 << 20

// maxTextBytes is how much of a text file on disk is read: the detectors search two million characters of a
// document, which take at most this many bytes. The rest of a larger log or export is left out.
const maxTextBytes = 4 * core.MaxTallyRunes

// File reads a file on disk — the content module of the agent (dlp-inspect) reads the files of a computer with
// it — as the parser of the Windows agent did (agent-windows/DocumentReader.cs, ReadFile):
//
//   - a key container is known by the beginning of a file of any size;
//   - an archive is opened up to MaxArchiveBytes and read from the disk member by member, within the same limits
//     on members, unpacked bytes, depth and time as an archive held in memory;
//   - a text file of any size is read by its beginning (maxTextBytes);
//   - any other file larger than MaxDocumentBytes is not read («size_limit»).
//
// progress, when it is not nil, is told after every member of an archive what the answer would be if the reading
// ran out of time there. An error is one of reading the file itself; what is wrong with its content is an answer.
func File(source io.ReaderAt, size int64, limits Limits, progress func(Result)) (Result, error) {
	r := newReader(limits)
	r.progress = progress
	head, err := readAt(source, min(size, 64<<10))
	if err != nil {
		return Result{}, err
	}
	r.addKeys(head)
	r.format = detect(head, source, size)
	r.checkpoint()
	switch {
	case isArchive(r.format):
		if size > MaxArchiveBytes {
			r.skip("size_limit")
		} else {
			r.unpack(source, size, r.format, 1)
		}
	case size > MaxDocumentBytes && r.format != "text":
		r.skip("size_limit")
	default:
		wanted := size
		if r.format == "text" {
			wanted = min(size, maxTextBytes)
		}
		data, err := readAt(source, wanted)
		if err != nil {
			return Result{}, err
		}
		r.read(data, r.format, 0, wanted < size)
	}
	return r.result(), nil
}

// readAt reads the beginning of a file; a file that ends earlier than it said gives what there is.
func readAt(source io.ReaderAt, length int64) ([]byte, error) {
	data := make([]byte, length)
	read, err := source.ReadAt(data, 0)
	if err != nil && !errors.Is(err, io.EOF) {
		return nil, err
	}
	return data[:read], nil
}
