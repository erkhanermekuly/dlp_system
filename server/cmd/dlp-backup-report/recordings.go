package main

import (
	"archive/tar"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"strings"

	"universitydlp/internal/seal"
)

func recordingsCommand(command string, args []string) int {
	flags := flag.NewFlagSet("dlp-backup-report "+command, flag.ContinueOnError)
	fail := func(err error) int {
		fmt.Fprintln(os.Stderr, "dlp-backup-report "+command+":", err)
		return 1
	}
	if command == "pack-recordings" {
		directory := flags.String("root", "", "recordings directory to archive to standard output")
		if flags.Parse(args) != nil || flags.NArg() != 0 || *directory == "" {
			flags.Usage()
			return 2
		}
		if err := packRecordings(os.Stdout, *directory); err != nil {
			return fail(err)
		}
		return 0
	}
	keyFile := flags.String("key-file", os.Getenv("DLP_BACKUP_KEY_FILE"), "backup key file (or DLP_BACKUP_KEY_FILE)")
	in := flags.String("in", "", "sealed recordings archive")
	out := flags.String("out", "", "new directory in which to extract the recordings")
	if flags.Parse(args) != nil || flags.NArg() != 0 || *keyFile == "" || *in == "" || *out == "" {
		flags.Usage()
		return 2
	}
	key, err := seal.ReadKey(*keyFile)
	if err != nil {
		return fail(err)
	}
	archive, err := os.Open(*in)
	if err != nil {
		return fail(err)
	}
	defer archive.Close()
	if err := unpackRecordings(archive, key, *out); err != nil {
		return fail(err)
	}
	return 0
}

// Recording keys are relative slash-separated paths on each supported server platform.
func validRecordingMember(name string) bool {
	return name != "." && fs.ValidPath(name) && !strings.ContainsAny(name, "\\:\x00")
}

func packRecordings(out io.Writer, directory string) error {
	root, err := os.OpenRoot(directory)
	if err != nil {
		return err
	}
	defer root.Close()
	archive := tar.NewWriter(out)
	if err := fs.WalkDir(root.FS(), ".", func(name string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if entry.IsDir() {
			return nil
		}
		info, err := entry.Info()
		if err != nil {
			return err
		}
		if !validRecordingMember(name) || !info.Mode().IsRegular() {
			return fmt.Errorf("unsupported entry in recordings: %q", name)
		}
		return packFile(archive, root, name, info)
	}); err != nil {
		return err
	}
	return archive.Close()
}

func packFile(archive *tar.Writer, root *os.Root, name string, info fs.FileInfo) error {
	file, err := root.Open(name)
	if err != nil {
		return err
	}
	defer file.Close()
	opened, err := file.Stat()
	if err != nil {
		return err
	}
	changed := fmt.Errorf("recording changed during backup: %q", name)
	if !opened.Mode().IsRegular() || !os.SameFile(info, opened) || info.Size() != opened.Size() || !info.ModTime().Equal(opened.ModTime()) {
		return changed
	}
	if err := archive.WriteHeader(&tar.Header{Name: name, Typeflag: tar.TypeReg, Mode: 0o600, Size: opened.Size()}); err != nil {
		return err
	}
	if _, err := io.CopyN(archive, file, opened.Size()); err != nil {
		return fmt.Errorf("copy recording %q: %w", name, err)
	}
	after, err := file.Stat()
	if err != nil {
		return err
	}
	if after.Size() != opened.Size() || !after.ModTime().Equal(opened.ModTime()) {
		return changed
	}
	return nil
}

func unpackRecordings(in io.Reader, key []byte, directory string) (err error) {
	// Reserve a new path exclusively. The caller can discard the rehearsal on failure without touching existing files.
	if err := os.Mkdir(directory, 0o700); err != nil {
		return err
	}
	defer func() {
		if err != nil {
			err = errors.Join(err, os.RemoveAll(directory))
		}
	}()
	root, err := os.OpenRoot(directory)
	if err != nil {
		return err
	}
	defer root.Close()

	reader, writer := io.Pipe()
	opened := make(chan error, 1)
	go func() {
		_, err := seal.Open(writer, in, key)
		_ = writer.CloseWithError(err)
		opened <- err
	}()
	err = extractRecordings(reader, root)
	_ = reader.CloseWithError(err)
	return errors.Join(err, <-opened)
}

type countedReader struct {
	io.Reader
	bytes int64
}

func (r *countedReader) Read(p []byte) (int, error) {
	n, err := r.Reader.Read(p)
	r.bytes += int64(n)
	return n, err
}

func extractRecordings(in io.Reader, root *os.Root) error {
	reader := &countedReader{Reader: in}
	archive := tar.NewReader(reader)
	for {
		before := reader.bytes
		header, err := archive.Next()
		if err == io.EOF {
			// tar.Reader also treats a bare EOF or a single zero block as EOF. The producer writes both blocks.
			if reader.bytes-before < 1024 {
				return errors.New("recordings archive is missing its tar terminator")
			}
			n, err := io.Copy(io.Discard, reader) // wait for the seal to authenticate the end
			if err != nil {
				return err
			}
			if n != 0 {
				return errors.New("unexpected data after the recordings archive")
			}
			return nil
		}
		if err != nil {
			return err
		}
		if !validRecordingMember(header.Name) || header.Typeflag != tar.TypeReg {
			return fmt.Errorf("unsupported recordings archive member: %q", header.Name)
		}
		if err := root.MkdirAll(path.Dir(header.Name), 0o700); err != nil {
			return err
		}
		file, err := root.OpenFile(header.Name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
		if err != nil {
			return err
		}
		_, err = io.Copy(file, archive)
		if err := errors.Join(err, file.Close()); err != nil {
			return err
		}
	}
}
