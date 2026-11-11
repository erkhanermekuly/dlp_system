package watch

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"strings"

	"universitydlp/internal/core"
)

// Recordings are files, not database rows: a watched user produces a few hundred megabytes a working day.
// Every file is sealed with AES-256-GCM; the key (DLP_RECORDING_KEY or its key file, by default
// data/recordings.key) is kept apart from the recordings folder (DLP_RECORDINGS_DIR, by default data/recordings).
// The functions below are the whole interface to the storage, so another backend can replace the folder later.

func recordingsRoot() string {
	if root := os.Getenv("DLP_RECORDINGS_DIR"); root != "" {
		return root
	}
	return filepath.Join("data", "recordings")
}

func sealer() (cipher.AEAD, error) {
	secret, err := core.SecretKey("DLP_RECORDING_KEY", "recordings.key", false)
	if err != nil {
		return nil, err
	}
	key, err := hex.DecodeString(strings.TrimSpace(string(secret)))
	if err != nil || len(key) != 32 {
		// A key given in another form is still a secret: derive the 32 bytes from it.
		sum := sha256.Sum256(secret)
		key = sum[:]
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

// storagePath resolves a storage key ("<order>/<day>/<frame>.bin") inside the recordings folder.
func storagePath(key string) (string, error) {
	clean := filepath.Clean(filepath.FromSlash(key))
	// Local means: not empty, not rooted, no drive or device name, and not climbing out with "..".
	if clean == "." || !filepath.IsLocal(clean) {
		return "", errors.New("recordings: invalid storage key")
	}
	return filepath.Join(recordingsRoot(), clean), nil
}

func putRecording(key string, data []byte) error {
	path, err := storagePath(key)
	if err != nil {
		return err
	}
	aead, err := sealer()
	if err != nil {
		return err
	}
	nonce := make([]byte, aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	// The storage key is bound into the seal: a file moved to another name does not open.
	return os.WriteFile(path, aead.Seal(nonce, nonce, data, []byte(key)), 0o600)
}

func getRecording(key string) ([]byte, error) {
	path, err := storagePath(key)
	if err != nil {
		return nil, err
	}
	sealed, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	aead, err := sealer()
	if err != nil {
		return nil, err
	}
	if len(sealed) < aead.NonceSize() {
		return nil, errors.New("recordings: the file is damaged")
	}
	return aead.Open(nil, sealed[:aead.NonceSize()], sealed[aead.NonceSize():], []byte(key))
}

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
