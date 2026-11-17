//go:build windows

package main

import (
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"universitydlp/internal/inspect"
)

// A file another program holds open with the right to delete it — the parser of the Windows agent read such a
// file, and so does the module; os.Open would not.
func TestFileHeldForDeletionIsRead(t *testing.T) {
	file := filepath.Join(t.TempDir(), "черновик.txt")
	if err := os.WriteFile(file, []byte("ИИН 900515300018"), 0o600); err != nil {
		t.Fatal(err)
	}
	name, err := syscall.UTF16PtrFromString(file)
	if err != nil {
		t.Fatal(err)
	}
	const deletion = 0x00010000 // DELETE: the right to delete or rename the file
	held, err := syscall.CreateFile(name, syscall.GENERIC_READ|deletion, syscall.FILE_SHARE_READ|syscall.FILE_SHARE_WRITE|syscall.FILE_SHARE_DELETE, nil, syscall.OPEN_EXISTING, syscall.FILE_ATTRIBUTE_NORMAL, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer syscall.CloseHandle(held)

	if plain, err := os.Open(file); err == nil {
		plain.Close()
		t.Log("os.Open shares deletion on this version of Go: open could be os.Open again")
	}
	if result := read(file, inspect.ServerLimits, nil); result.Status != "inspected" || !found(result, "kz_iin") {
		t.Fatalf("a file held for deletion: %+v", result)
	}

	// While the module has the file open it may be renamed and deleted: the module is in nobody's way.
	opened, err := open(file)
	if err != nil {
		t.Fatal(err)
	}
	defer opened.Close()
	renamed := file + ".старый"
	if err := os.Rename(file, renamed); err != nil {
		t.Fatalf("a file the module reads could not be renamed: %v", err)
	}
	if err := os.Remove(renamed); err != nil {
		t.Fatalf("a file the module reads could not be deleted: %v", err)
	}
}

// A file a program keeps to itself cannot be read: that is an answer too.
func TestFileKeptByAnotherProgramIsUnreadable(t *testing.T) {
	file := filepath.Join(t.TempDir(), "занят.txt")
	if err := os.WriteFile(file, []byte("ИИН 900515300018"), 0o600); err != nil {
		t.Fatal(err)
	}
	name, _ := syscall.UTF16PtrFromString(file)
	kept, err := syscall.CreateFile(name, syscall.GENERIC_READ, 0, nil, syscall.OPEN_EXISTING, syscall.FILE_ATTRIBUTE_NORMAL, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer syscall.CloseHandle(kept)
	if result := read(file, inspect.ServerLimits, nil); result.Status != "not_inspected" || result.Reason != "unreadable" {
		t.Fatalf("a file kept by another program: %+v", result)
	}
}

// A path longer than the classic limit of Windows, as folders on a removable medium may be.
func TestLongPathIsRead(t *testing.T) {
	folder := t.TempDir()
	for range 12 {
		folder = filepath.Join(folder, "очень длинное имя папки для проверки")
	}
	if err := os.MkdirAll(folder, 0o700); err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(folder, "заявление.txt")
	if err := os.WriteFile(file, []byte("ИИН 900515300018"), 0o600); err != nil {
		t.Fatal(err)
	}
	if len(file) < 400 || !strings.HasPrefix(extended(file), `\\?\`) {
		t.Fatalf("the path is %d bytes: %s", len(file), extended(file))
	}
	if result := read(file, inspect.ServerLimits, nil); result.Status != "inspected" || !found(result, "kz_iin") {
		t.Fatalf("a file on a long path: %+v", result)
	}
}
