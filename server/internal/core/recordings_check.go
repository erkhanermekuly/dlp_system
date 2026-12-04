package core

import (
	"bytes"
	"context"
	"crypto/cipher"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sync"

	"universitydlp/internal/cryptomod"
)

// RecordingsCheck reports whether every recording referenced by the restored database opens and matches its metadata.
type RecordingsCheck struct {
	Valid bool                            `json:"valid"`
	Kinds map[string]RecordingCheckCounts `json:"kinds"`
}

type RecordingCheckCounts struct {
	Verified int64 `json:"verified"`
	NoFile   int64 `json:"no_file"`
	Missing  int64 `json:"missing"`
	Invalid  int64 `json:"invalid"`
}

// Queries select only storage metadata. Live playback records some states without an image by design.
var recordingsCheckQueries = []struct {
	kind  string
	query string
}{
	{"watch_frames", "SELECT storage_key, size, sha256, '' FROM recording_frames"},
	{"shadow_copies", "SELECT storage_key, stored, sha256, '' FROM watch_shadow_copies"},
	{"live_frames", "SELECT storage_key, size, sha256, state FROM live_recording_frames"},
	{"server_frames", "SELECT storage_key, size, sha256, '' FROM admin_session_frames"},
	{"server_terminal", "SELECT storage_key, size, sha256, '' FROM admin_session_terminal"},
}

// CheckRestoredRecordings only reads the restored database and the extracted recording directory.
func CheckRestoredRecordings(ctx context.Context, address, directory string) (RecordingsCheck, error) {
	report := RecordingsCheck{Kinds: make(map[string]RecordingCheckCounts, len(recordingsCheckQueries))}
	root, err := os.OpenRoot(directory)
	if err != nil {
		return report, errors.New("не удалось открыть восстановленный каталог записей")
	}
	defer root.Close()
	db, err := openDB(address, true)
	if db != nil {
		defer db.SQL.Close()
	}
	if err != nil {
		return report, errors.New("не удалось открыть восстановленную базу данных")
	}
	options := &sql.TxOptions{}
	if db.Dialect == "postgres" {
		options.Isolation = sql.LevelRepeatableRead
		options.ReadOnly = true
	}
	tx, err := db.SQL.BeginTx(ctx, options)
	if err != nil {
		return report, errors.New("не удалось начать чтение восстановленной базы данных")
	}
	defer tx.Rollback()
	cipherForFiles := sync.OnceValues(existingRecordingCipher)
	valid := true
	for _, check := range recordingsCheckQueries {
		rows, err := tx.QueryContext(ctx, check.query)
		if err != nil {
			return report, fmt.Errorf("не удалось прочитать каталог записей: %s", check.kind)
		}
		counts, err := checkRecordingRows(root, rows, cipherForFiles)
		_ = rows.Close()
		report.Kinds[check.kind] = counts
		if err != nil {
			return report, fmt.Errorf("проверка записей %s: %w", check.kind, err)
		}
		valid = valid && counts.Missing == 0 && counts.Invalid == 0
	}
	if err := tx.Commit(); err != nil {
		return report, errors.New("не удалось завершить чтение восстановленной базы данных")
	}
	report.Valid = valid
	return report, nil
}

func checkRecordingRows(root *os.Root, rows *sql.Rows, cipherForFiles func() (cipher.AEAD, error)) (RecordingCheckCounts, error) {
	var counts RecordingCheckCounts
	for rows.Next() {
		var key, expectedHash, state string
		var size int64
		if err := rows.Scan(&key, &size, &expectedHash, &state); err != nil {
			return counts, errors.New("не удалось прочитать метаданные записи")
		}
		if key == "" && size == 0 && liveStateWithoutFile(state, expectedHash) {
			counts.NoFile++
			continue
		}
		path, pathErr := recordingRelativePath(key)
		hash, hashErr := hex.DecodeString(expectedHash)
		if pathErr != nil || hashErr != nil || len(hash) != 32 || size < 0 || size > 25<<20 {
			counts.Invalid++
			continue
		}
		aead, err := cipherForFiles()
		if err != nil {
			return counts, err
		}
		err = checkRecordingFile(root, aead, key, path, size, hash)
		switch {
		case err == nil:
			counts.Verified++
		case errors.Is(err, os.ErrNotExist):
			counts.Missing++
		default:
			counts.Invalid++
		}
	}
	if rows.Err() != nil {
		return counts, errors.New("не удалось дочитать метаданные записей")
	}
	return counts, nil
}

func liveStateWithoutFile(state, hash string) bool {
	switch state {
	case "starting", "locked", "paused", "no_session", "failed":
		// Demo data records the hash of the empty image. Actual status-only frames have an empty digest.
		return hash == "" || hash == Digest("")
	}
	return false
}

func existingRecordingCipher() (cipher.AEAD, error) {
	secret := []byte(os.Getenv("DLP_RECORDING_KEY"))
	if len(secret) == 0 {
		path := os.Getenv("DLP_RECORDING_KEY_FILE")
		if path == "" {
			path = filepath.Join("data", "recordings.key")
		}
		var err error
		secret, err = os.ReadFile(path)
		if err != nil {
			return nil, errors.New("не удалось прочитать ключ записей")
		}
	}
	if len(bytes.TrimSpace(secret)) == 0 {
		return nil, errors.New("ключ записей пуст")
	}
	aead, err := recordingCipher(secret)
	if err != nil {
		return nil, errors.New("не удалось использовать ключ записей")
	}
	return aead, nil
}

func checkRecordingFile(root *os.Root, aead cipher.AEAD, key, path string, size int64, hash []byte) error {
	want := size + int64(aead.NonceSize()+aead.Overhead())
	info, err := root.Stat(path)
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() || info.Size() != want {
		return errors.New("recordings: invalid file size or type")
	}
	file, err := root.Open(path)
	if err != nil {
		return err
	}
	defer file.Close()
	sealed, err := io.ReadAll(io.LimitReader(file, want+1))
	if err != nil {
		return err
	}
	if int64(len(sealed)) != want {
		return errors.New("recordings: invalid file size")
	}
	plain, err := openRecording(aead, key, sealed)
	if err != nil {
		return err
	}
	if int64(len(plain)) != size || !cryptomod.Equal(cryptomod.Sum(plain), hash) {
		return errors.New("recordings: content does not match the index")
	}
	return nil
}
