//go:build windows

package main

import (
	"os"
	"strings"
	"syscall"
)

// open opens a file for reading and lets other programs go on reading it, writing to it, renaming and deleting
// it, as the parser of the Windows agent did. os.Open does not share deletion: a file that a program holds with
// the right to delete it — an editor that saves through a temporary file, a browser finishing a download — would
// not open at all.
func open(path string) (*os.File, error) {
	name, err := syscall.UTF16PtrFromString(extended(path))
	if err != nil {
		return nil, &os.PathError{Op: "open", Path: path, Err: err}
	}
	handle, err := syscall.CreateFile(name, syscall.GENERIC_READ, syscall.FILE_SHARE_READ|syscall.FILE_SHARE_WRITE|syscall.FILE_SHARE_DELETE, nil, syscall.OPEN_EXISTING, syscall.FILE_ATTRIBUTE_NORMAL, 0)
	if err != nil {
		return nil, &os.PathError{Op: "open", Path: path, Err: err}
	}
	return os.NewFile(uintptr(handle), path), nil
}

// extended gives a long path the form Windows takes at any length; the os package does the same for its own calls.
func extended(path string) string {
	if len(path) < 248 || strings.HasPrefix(path, `\\?\`) || strings.HasPrefix(path, `\\.\`) {
		return path
	}
	full, err := syscall.FullPath(path)
	if err != nil {
		return path
	}
	if strings.HasPrefix(full, `\\`) {
		return `\\?\UNC\` + full[2:]
	}
	return `\\?\` + full
}
