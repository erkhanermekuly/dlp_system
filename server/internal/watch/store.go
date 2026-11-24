package watch

import (
	"errors"
	"os"
	"path/filepath"

	"universitydlp/internal/core"
)

// The recordings of special control and of sessions on protected servers are kept in the shared sealed store of
// the server (core/recordings.go: AES-256-GCM files in the recordings folder, the key kept apart). These names are
// the interface the module uses.

func recordingsRoot() string { return core.RecordingsRoot() }

func storagePath(key string) (string, error) { return core.RecordingPath(key) }

func putRecording(key string, data []byte) error { return core.PutRecording(key, data) }

func getRecording(key string) ([]byte, error) { return core.GetRecording(key) }

// removeSessionRecordings deletes everything stored for a session on a server.
func removeSessionRecordings(sessionID string) error {
	if !core.IsUUID(sessionID) {
		return errors.New("recordings: invalid session")
	}
	return os.RemoveAll(filepath.Join(recordingsRoot(), "sessions", sessionID))
}

// removeRecordings deletes everything stored for an order.
func removeRecordings(orderID string) error {
	if !core.IsUUID(orderID) {
		return errors.New("recordings: invalid order")
	}
	return os.RemoveAll(filepath.Join(recordingsRoot(), orderID))
}
