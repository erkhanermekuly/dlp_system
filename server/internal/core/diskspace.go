package core

import (
	"os"
	"path/filepath"
	"strings"
)

// DiskSpace is the room left on a file system the installation writes to (ТЗ 2.1, DP-06): the database, screen
// recordings, evidence, backups. Folders on one file system are reported once, together.
type DiskSpace struct {
	Paths []string `json:"paths"`
	Free  uint64   `json:"free_bytes"` // what the server may still write
	Total uint64   `json:"total_bytes"`
}

// FreePercent is the free share of the file system, 0 … 100.
func (d DiskSpace) FreePercent() float64 {
	if d.Total == 0 {
		return 100
	}
	return float64(d.Free) * 100 / float64(d.Total)
}

// DiskPaths are the folders whose file systems are watched: DLP_DISK_PATHS (separated like PATH; the installation
// names the data, database and backup folders there), by default the folder of an SQLite database, the screen
// recordings and the working folder.
func DiskPaths() []string {
	var paths []string
	if listed := os.Getenv("DLP_DISK_PATHS"); listed != "" {
		paths = filepath.SplitList(listed)
	} else {
		if address := os.Getenv("DATABASE_URL"); strings.HasPrefix(address, "sqlite:///") {
			paths = append(paths, filepath.Dir(strings.TrimPrefix(address, "sqlite:///")))
		}
		paths = append(paths, RecordingsRoot(), ".")
	}
	out, seen := []string{}, map[string]bool{}
	for _, path := range paths {
		if path = strings.TrimSpace(path); path == "" {
			continue
		}
		if absolute, err := filepath.Abs(path); err == nil {
			path = absolute
		}
		if !seen[path] {
			seen[path] = true
			out = append(out, path)
		}
	}
	return out
}

// DiskUsage measures the file systems of DiskPaths. A folder that does not exist (yet) or cannot be measured is
// left out.
func DiskUsage() []DiskSpace {
	out, index := []DiskSpace{}, map[string]int{}
	for _, path := range DiskPaths() {
		free, total, volume, err := diskSpace(path)
		if err != nil {
			continue
		}
		if at, known := index[volume]; known {
			out[at].Paths = append(out[at].Paths, path)
			continue
		}
		index[volume] = len(out)
		out = append(out, DiskSpace{Paths: []string{path}, Free: free, Total: total})
	}
	return out
}
