// Package seal encrypts backup archives (ТЗ 2.1, SC-03) as a stream: AES-256-GCM in chunks of 1 MiB, so an archive
// of any size passes through without being held in memory.
//
// Format:
//
//	"DLPSEAL1"                 8 bytes, the magic
//	key id                     8 bytes, the first bytes of SHA-256 of the key: a wrong key is named, not guessed at
//	nonce prefix               8 bytes, random for each archive
//	chunks                     4-byte big-endian length of the sealed chunk, then the chunk
//
// The nonce of chunk n is the prefix followed by n (4 bytes); the additional data of each chunk is the header, n and
// a flag that marks the last chunk. A reordered, repeated or dropped chunk, a cut-off end or anything appended after
// the last chunk fails to open.
package seal

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
)

const (
	magic     = "DLPSEAL1"
	headerLen = 24
	chunkSize = 1 << 20
	// KeySize is the size of a key: 32 random bytes, kept in a file as base64.
	KeySize = 32
)

var (
	// ErrWrongKey means the archive was sealed with another key.
	ErrWrongKey = errors.New("the archive was sealed with another key")
	// ErrDamaged means the archive was changed, cut off or is not a sealed archive.
	ErrDamaged = errors.New("the archive is damaged, cut off or was changed")
)

// NewKey makes a key and returns it as the text of a key file.
func NewKey() (string, error) {
	key := make([]byte, KeySize)
	if _, err := rand.Read(key); err != nil {
		return "", err
	}
	return base64.StdEncoding.EncodeToString(key) + "\n", nil
}

// ParseKey reads the text of a key file.
func ParseKey(text string) ([]byte, error) {
	key, err := base64.StdEncoding.DecodeString(strings.TrimSpace(text))
	if err != nil || len(key) != KeySize {
		return nil, errors.New("a backup key is 32 bytes in base64 (make one with: dlp-backup-report keygen)")
	}
	return key, nil
}

// ReadKey reads a key file.
func ReadKey(path string) ([]byte, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return ParseKey(string(raw))
}

func keyID(key []byte) []byte {
	sum := sha256.Sum256(key)
	return sum[:8]
}

func aead(key []byte) (cipher.AEAD, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

func chunkData(header []byte, n uint32, last bool) (nonce, ad []byte) {
	nonce = make([]byte, 12)
	copy(nonce, header[16:24])
	binary.BigEndian.PutUint32(nonce[8:], n)
	ad = make([]byte, 0, headerLen+5)
	ad = append(ad, header...)
	ad = binary.BigEndian.AppendUint32(ad, n)
	if last {
		ad = append(ad, 1)
	} else {
		ad = append(ad, 0)
	}
	return nonce, ad
}

// Seal encrypts everything from r to w and returns the number of plain bytes.
func Seal(w io.Writer, r io.Reader, key []byte) (int64, error) {
	gcm, err := aead(key)
	if err != nil {
		return 0, err
	}
	header := make([]byte, headerLen)
	copy(header, magic)
	copy(header[8:16], keyID(key))
	if _, err := rand.Read(header[16:24]); err != nil {
		return 0, err
	}
	if _, err := w.Write(header); err != nil {
		return 0, err
	}
	// One chunk is read ahead, so that the last one is known to be the last when it is sealed.
	current := make([]byte, chunkSize)
	next := make([]byte, chunkSize)
	n, err := io.ReadFull(r, current)
	if err != nil && err != io.ErrUnexpectedEOF && err != io.EOF {
		return 0, err
	}
	var total int64
	for index := uint32(0); ; index++ {
		if index == ^uint32(0) {
			return total, errors.New("archive too large")
		}
		m, rerr := 0, error(nil)
		last := n < chunkSize
		if !last {
			m, rerr = io.ReadFull(r, next)
			if rerr != nil && rerr != io.ErrUnexpectedEOF && rerr != io.EOF {
				return total, rerr
			}
			last = m == 0
		}
		nonce, ad := chunkData(header, index, last)
		sealed := gcm.Seal(nil, nonce, current[:n], ad)
		var size [4]byte
		binary.BigEndian.PutUint32(size[:], uint32(len(sealed)))
		if _, err := w.Write(size[:]); err != nil {
			return total, err
		}
		if _, err := w.Write(sealed); err != nil {
			return total, err
		}
		total += int64(n)
		if last {
			return total, nil
		}
		current, next = next, current
		n = m
	}
}

// Open decrypts a sealed archive from r to w and returns the number of plain bytes. What it wrote before an error
// must be thrown away: the error may only show at the end.
func Open(w io.Writer, r io.Reader, key []byte) (int64, error) {
	gcm, err := aead(key)
	if err != nil {
		return 0, err
	}
	header := make([]byte, headerLen)
	if _, err := io.ReadFull(r, header); err != nil || string(header[:8]) != magic {
		return 0, ErrDamaged
	}
	if !bytes.Equal(header[8:16], keyID(key)) {
		return 0, ErrWrongKey
	}
	var total int64
	limit := uint32(chunkSize + gcm.Overhead())
	for index := uint32(0); ; index++ {
		var size [4]byte
		if _, err := io.ReadFull(r, size[:]); err != nil {
			return total, ErrDamaged // the end came before the last chunk
		}
		length := binary.BigEndian.Uint32(size[:])
		if length < uint32(gcm.Overhead()) || length > limit {
			return total, ErrDamaged
		}
		sealed := make([]byte, length)
		if _, err := io.ReadFull(r, sealed); err != nil {
			return total, ErrDamaged
		}
		var plain []byte
		last, opened := false, false
		for _, flag := range []bool{false, true} {
			nonce, ad := chunkData(header, index, flag)
			if out, err := gcm.Open(nil, nonce, sealed, ad); err == nil {
				plain, last, opened = out, flag, true // an empty archive opens to an empty (nil) chunk
				break
			}
		}
		if !opened {
			return total, ErrDamaged
		}
		if _, err := w.Write(plain); err != nil {
			return total, err
		}
		total += int64(len(plain))
		if last {
			var extra [1]byte
			if n, _ := r.Read(extra[:]); n > 0 {
				return total, fmt.Errorf("%w: data after the last chunk", ErrDamaged)
			}
			return total, nil
		}
	}
}
