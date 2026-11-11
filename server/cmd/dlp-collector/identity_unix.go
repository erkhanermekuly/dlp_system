//go:build !windows

package main

import (
	"errors"
	"fmt"
	"os"
	"syscall"
)

// identity names the file itself, whatever its path: "<device number>:<inode number>".
// These are the numbers the collector of release 0.5.0 wrote (st_dev and st_ino of Python's os.stat),
// so its checkpoint files stay valid and the identifiers of already delivered lines do not change.
func identity(file *os.File) (string, error) {
	info, err := file.Stat()
	if err != nil {
		return "", err
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return "", errors.New("the file system reports no device and inode numbers")
	}
	return fmt.Sprintf("%d:%d", uint64(stat.Dev), uint64(stat.Ino)), nil
}
