package recorder

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// Identity is the registration of this server with the DLP server. The file holds the device's token and is
// readable only by its owner: the service account of the daemon (and root).
type Identity struct {
	Server     string `json:"server"`
	EndpointID string `json:"endpoint_id"`
	AgentToken string `json:"agent_token"`
	Hostname   string `json:"hostname"`
	CAFile     string `json:"ca_file,omitempty"`
	EnrolledAt string `json:"enrolled_at"`
}

// LoadIdentity reads the registration.
func LoadIdentity(path string) (*Identity, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var id Identity
	if err := json.Unmarshal(raw, &id); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	if id.Server == "" || id.EndpointID == "" || id.AgentToken == "" {
		return nil, fmt.Errorf("%s: incomplete registration", path)
	}
	return &id, nil
}

// WriteFileAtomic replaces a file in one step with the given mode, so it is never seen half-written.
func WriteFileAtomic(path string, data []byte, mode os.FileMode) error {
	temporary, err := os.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+".*")
	if err != nil {
		return err
	}
	name := temporary.Name()
	defer os.Remove(name) // a no-op once renamed
	if err := temporary.Chmod(mode); err != nil && !isUnsupported(err) {
		temporary.Close()
		return err
	}
	if _, err := temporary.Write(data); err != nil {
		temporary.Close()
		return err
	}
	if err := temporary.Sync(); err != nil {
		temporary.Close()
		return err
	}
	if err := temporary.Close(); err != nil {
		return err
	}
	return os.Rename(name, path)
}

// isUnsupported tolerates file systems (and Windows, where the unit tests also run) without POSIX modes.
func isUnsupported(err error) bool {
	return errors.Is(err, errors.ErrUnsupported)
}

// Enroll registers this server with a one-time token and saves the identity (mode 0600). A random key of the
// device is kept beside the identity until the server answered, so running the command again after a lost answer
// with the same token gets the same registration instead of "token already used".
func Enroll(ctx context.Context, server, token, hostname, osName, caFile, path string) (*Identity, error) {
	if token == "" {
		return nil, errors.New("an enrollment token is required")
	}
	client, err := NewClient(server, "", caFile)
	if err != nil {
		return nil, err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return nil, err
	}
	pending := path + ".pending"
	key := ""
	if raw, err := os.ReadFile(pending); err == nil {
		key = strings.TrimSpace(string(raw))
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	if len(key) != 64 {
		var random [32]byte
		if _, err := rand.Read(random[:]); err != nil {
			return nil, err
		}
		key = hex.EncodeToString(random[:])
		if err := WriteFileAtomic(pending, []byte(key), 0o600); err != nil {
			return nil, err
		}
	}
	answer, err := client.Enroll(ctx, token, hostname, osName, key)
	if err != nil {
		return nil, err
	}
	id := &Identity{Server: strings.TrimRight(server, "/"), EndpointID: answer.EndpointID, AgentToken: answer.AgentToken,
		Hostname: hostname, CAFile: caFile, EnrolledAt: Stamp(time.Now())}
	raw, err := json.MarshalIndent(id, "", "  ")
	if err != nil {
		return nil, err
	}
	if err := WriteFileAtomic(path, raw, 0o600); err != nil {
		return nil, err
	}
	_ = os.Remove(pending)
	return id, nil
}
