package inspect

import (
	"archive/tar"
	"archive/zip"
	"bufio"
	"compress/bzip2"
	"compress/gzip"
	"errors"
	"io"
	"strings"

	"github.com/bodgit/sevenzip"
	"github.com/nwaples/rardecode/v2"
	"github.com/ulikunitz/xz"
)

// isEncryption tells an error of a password-protected archive from one of a damaged archive.
func isEncryption(err error) bool {
	if err == nil {
		return false
	}
	var read sevenzip.ReadError
	if errors.As(err, &read) && read.Encrypted {
		return true
	}
	var pointer *sevenzip.ReadError
	if errors.As(err, &pointer) && pointer != nil && pointer.Encrypted {
		return true
	}
	if errors.Is(err, rardecode.ErrArchiveEncrypted) || errors.Is(err, rardecode.ErrArchivedFileEncrypted) || errors.Is(err, rardecode.ErrBadPassword) {
		return true
	}
	text := strings.ToLower(err.Error())
	return strings.Contains(text, "password") || strings.Contains(text, "encrypt")
}

// unpack opens an archive — held in memory, or a file on disk that is never loaded whole — and reads its members
// one by one.
func (r *reader) unpack(source io.ReaderAt, size int64, kind string, depth int) {
	if depth > maxDepth {
		r.skip("archive_depth")
		return
	}
	defer func() {
		if recover() != nil {
			r.damaged++
		}
	}()
	// The formats read from the beginning to the end are read through a buffer: a file on disk is not asked for
	// every few bytes.
	stream := func() io.Reader { return bufio.NewReaderSize(io.NewSectionReader(source, 0, size), 64<<10) }
	switch kind {
	case "gzip", "bzip2", "xz":
		r.decompress(stream(), kind, depth)
	case "zip":
		archive, err := zip.NewReader(source, size)
		if err != nil && !errors.Is(err, zip.ErrInsecurePath) {
			r.damaged++
			return
		}
		for _, file := range archive.File {
			if file.FileInfo().IsDir() {
				continue
			}
			if !r.member(int64(file.UncompressedSize64), file.Flags&1 != 0, func() (io.ReadCloser, error) { return file.Open() }, depth) {
				return
			}
		}
	case "rar":
		archive, err := rardecode.NewReader(stream())
		if err != nil {
			r.failed(err)
			return
		}
		for {
			header, err := archive.Next()
			if err == io.EOF {
				return
			}
			if err != nil {
				// An encrypted list of members, or the rest of a damaged archive.
				r.failed(err)
				return
			}
			if header.IsDir {
				continue
			}
			size := header.UnPackedSize
			if header.UnKnownSize {
				size = -1
			}
			if !r.member(size, header.Encrypted, func() (io.ReadCloser, error) { return io.NopCloser(archive), nil }, depth) {
				return
			}
		}
	case "7z":
		archive, err := sevenzip.NewReader(source, size)
		if err != nil {
			r.failed(err)
			return
		}
		for _, file := range archive.File {
			if file.FileInfo().IsDir() {
				continue
			}
			if !r.member(int64(file.UncompressedSize), false, func() (io.ReadCloser, error) { return file.Open() }, depth) {
				return
			}
		}
	case "tar":
		archive := tar.NewReader(stream())
		for {
			header, err := archive.Next()
			if err == io.EOF {
				return
			}
			if err != nil {
				r.damaged++
				return
			}
			if header.Typeflag != tar.TypeReg && header.Typeflag != tar.TypeRegA {
				continue
			}
			if !r.member(header.Size, false, func() (io.ReadCloser, error) { return io.NopCloser(archive), nil }, depth) {
				return
			}
		}
	}
}

func (r *reader) failed(err error) {
	if isEncryption(err) {
		r.encrypted++
	} else {
		r.damaged++
	}
}

// decompress unpacks a single compressed stream (often a tar archive: .tar.gz) and reads it as a member.
func (r *reader) decompress(packed io.Reader, kind string, depth int) {
	room := min(int64(MaxDocumentBytes), maxUnpacked-r.unpacked)
	if room <= 0 {
		r.skip("archive_limit")
		return
	}
	var stream io.Reader
	var err error
	switch kind {
	case "gzip":
		var reader *gzip.Reader
		if reader, err = gzip.NewReader(packed); err == nil {
			stream = reader
		}
	case "bzip2":
		stream = bzip2.NewReader(packed)
	default:
		stream, err = xz.NewReader(packed)
	}
	if err != nil {
		r.damaged++
		return
	}
	inner, err := io.ReadAll(io.LimitReader(stream, room+1))
	if err != nil {
		r.damaged++
		return
	}
	r.members++
	if int64(len(inner)) > room {
		r.unpacked += room
		r.skip("size_limit")
		return
	}
	r.unpacked += int64(len(inner))
	r.addKeys(inner)
	r.read(inner, Detect(inner), depth, false)
	r.checkpoint()
}

// member reads one member of an archive; false when no further member may be read (a limit is reached).
func (r *reader) member(size int64, encrypted bool, open func() (io.ReadCloser, error), depth int) bool {
	r.members++
	if r.members > maxMembers {
		r.skip("archive_limit")
		return false
	}
	if r.late() {
		r.skip("time_limit")
		return false
	}
	if encrypted {
		r.encrypted++
		return true
	}
	room := min(int64(MaxDocumentBytes), maxUnpacked-r.unpacked)
	if room <= 0 {
		r.skip("archive_limit")
		return false
	}
	if size > room {
		r.skip("size_limit")
		return true
	}
	stream, err := open()
	if err != nil {
		r.failed(err)
		return true
	}
	data, err := io.ReadAll(io.LimitReader(stream, room+1))
	stream.Close()
	if err != nil {
		r.failed(err)
		return true
	}
	if int64(len(data)) > room {
		// The size in the header was false (an archive bomb says it is small).
		r.unpacked += room
		r.skip("size_limit")
		return true
	}
	r.unpacked += int64(len(data))
	r.addKeys(data)
	r.read(data, Detect(data), depth, false)
	r.checkpoint()
	return true
}
