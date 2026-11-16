package core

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
)

// Screen recordings (special control, sessions on protected servers, recorded live viewings) are files, not
// database rows: a recorded screen produces a few hundred megabytes a working day. Every file is sealed with
// AES-256-GCM; the key (DLP_RECORDING_KEY or its key file, by default data/recordings.key) is kept apart from the
// recordings folder (DLP_RECORDINGS_DIR, by default data/recordings). The functions below are the whole interface
// to the storage, so another backend can replace the folder later.

// RecordingsRoot is the folder the recordings are kept in.
func RecordingsRoot() string {
	if root := os.Getenv("DLP_RECORDINGS_DIR"); root != "" {
		return root
	}
	return filepath.Join("data", "recordings")
}

func recordingSealer() (cipher.AEAD, error) {
	secret, err := SecretKey("DLP_RECORDING_KEY", "recordings.key", false)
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

// RecordingPath resolves a storage key ("<order>/<day>/<frame>.bin", "live/<recording>/<seq>.bin") inside the
// recordings folder.
func RecordingPath(key string) (string, error) {
	clean := filepath.Clean(filepath.FromSlash(key))
	// Local means: not empty, not rooted, no drive or device name, and not climbing out with "..".
	if clean == "." || !filepath.IsLocal(clean) {
		return "", errors.New("recordings: invalid storage key")
	}
	return filepath.Join(RecordingsRoot(), clean), nil
}

// PutRecording seals data and stores it under the key.
func PutRecording(key string, data []byte) error {
	path, err := RecordingPath(key)
	if err != nil {
		return err
	}
	aead, err := recordingSealer()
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

// GetRecording opens what PutRecording stored under the key.
func GetRecording(key string) ([]byte, error) {
	path, err := RecordingPath(key)
	if err != nil {
		return nil, err
	}
	sealed, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	aead, err := recordingSealer()
	if err != nil {
		return nil, err
	}
	if len(sealed) < aead.NonceSize() {
		return nil, errors.New("recordings: the file is damaged")
	}
	return aead.Open(nil, sealed[:aead.NonceSize()], sealed[aead.NonceSize():], []byte(key))
}

// RemoveRecordingFolder deletes a folder of the recordings ("live/<recording>"), and everything in it.
func RemoveRecordingFolder(folder string) error {
	path, err := RecordingPath(folder)
	if err != nil {
		return err
	}
	return os.RemoveAll(path)
}
