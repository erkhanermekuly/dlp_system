//go:build !windows

package main

import "os"

// open opens a file for reading. Only Windows lets a program keep others from a file it has opened; elsewhere
// there is nothing to share.
func open(path string) (*os.File, error) {
	return os.Open(path)
}
