package core

import (
	"fmt"

	"golang.org/x/sys/unix"
)

// diskSpace gives the room on the file system of path: what an unprivileged writer may still use, the size, and the
// identifier of the file system.
func diskSpace(path string) (free, total uint64, volume string, err error) {
	var stat unix.Statfs_t
	if err := unix.Statfs(path, &stat); err != nil {
		return 0, 0, "", err
	}
	size := uint64(stat.Bsize)
	return stat.Bavail * size, stat.Blocks * size, fmt.Sprintf("%x:%x", stat.Fsid.Val[0], stat.Fsid.Val[1]), nil
}
