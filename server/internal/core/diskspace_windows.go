package core

import (
	"path/filepath"
	"strings"

	"golang.org/x/sys/windows"
)

// diskSpace gives the room on the volume of path: what this account may still use, the size, and the volume.
func diskSpace(path string) (free, total uint64, volume string, err error) {
	name, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return 0, 0, "", err
	}
	var available, size, all uint64
	if err := windows.GetDiskFreeSpaceEx(name, &available, &size, &all); err != nil {
		return 0, 0, "", err
	}
	return available, size, strings.ToUpper(filepath.VolumeName(path)), nil
}
