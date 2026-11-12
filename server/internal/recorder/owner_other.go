//go:build !linux

package recorder

import "os"

// ownedByRoot: queued PAM reports exist on Linux only; elsewhere (the tests) any file counts.
func ownedByRoot(os.FileInfo) bool { return true }
