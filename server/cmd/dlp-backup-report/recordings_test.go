package main

import (
	"archive/tar"
	"bytes"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"testing"

	"universitydlp/internal/seal"
)

func sealedRecordings(t *testing.T, archive []byte, key []byte) []byte {
	t.Helper()
	var encrypted bytes.Buffer
	if _, err := seal.Seal(&encrypted, bytes.NewReader(archive), key); err != nil {
		t.Fatal(err)
	}
	return encrypted.Bytes()
}

func TestRecordingArchiveRoundTrip(t *testing.T) {
	source := t.TempDir()
	nested := filepath.Join(source, "live", "viewing")
	if err := os.MkdirAll(nested, 0o700); err != nil {
		t.Fatal(err)
	}
	original := bytes.Repeat([]byte{0, 0xff, '\n', '\r'}, (1<<18)+1)
	if err := os.WriteFile(filepath.Join(nested, "0001.bin"), original, 0o600); err != nil {
		t.Fatal(err)
	}
	var archive bytes.Buffer
	if err := packRecordings(&archive, source); err != nil {
		t.Fatal(err)
	}
	key := bytes.Repeat([]byte{1}, seal.KeySize)
	encrypted := sealedRecordings(t, archive.Bytes(), key)
	destination := filepath.Join(t.TempDir(), "recordings")
	if err := unpackRecordings(bytes.NewReader(encrypted), key, destination); err != nil {
		t.Fatal(err)
	}
	restored, err := os.ReadFile(filepath.Join(destination, "live", "viewing", "0001.bin"))
	if err != nil || !bytes.Equal(original, restored) {
		t.Fatalf("recording did not round-trip: %v", err)
	}
	if err := unpackRecordings(bytes.NewReader(encrypted), key, destination); !errors.Is(err, fs.ErrExist) {
		t.Fatalf("an existing destination must be rejected: %v", err)
	}
}

func TestUnpackRecordingsRejectsIncompleteOrDamagedArchives(t *testing.T) {
	var empty bytes.Buffer
	if err := packRecordings(&empty, t.TempDir()); err != nil {
		t.Fatal(err)
	}
	key := bytes.Repeat([]byte{2}, seal.KeySize)
	good := sealedRecordings(t, empty.Bytes(), key)
	for name, archive := range map[string][]byte{
		"missing tar terminator": sealedRecordings(t, empty.Bytes()[:len(empty.Bytes())-512], key),
		"truncated seal":         good[:len(good)-1],
		"extra encrypted data":   append(bytes.Clone(good), 1),
	} {
		t.Run(name, func(t *testing.T) {
			destination := filepath.Join(t.TempDir(), "recordings")
			if err := unpackRecordings(bytes.NewReader(archive), key, destination); err == nil {
				t.Fatal("invalid archive accepted")
			}
			if _, err := os.Stat(destination); !os.IsNotExist(err) {
				t.Fatalf("failed restore left a destination: %v", err)
			}
		})
	}
}

func TestRecordingArchiveRejectsNonRegularMembers(t *testing.T) {
	var archive bytes.Buffer
	w := tar.NewWriter(&archive)
	if err := w.WriteHeader(&tar.Header{Name: "link", Linkname: "recording", Typeflag: tar.TypeSymlink, Mode: 0o600}); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	key := make([]byte, seal.KeySize)
	destination := filepath.Join(t.TempDir(), "recordings")
	if err := unpackRecordings(bytes.NewReader(sealedRecordings(t, archive.Bytes(), key)), key, destination); err == nil {
		t.Fatal("non-regular member accepted")
	}
}
