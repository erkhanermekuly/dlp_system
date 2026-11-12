package seal

import (
	"bytes"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"testing"
)

func key(t *testing.T) []byte {
	t.Helper()
	text, err := NewKey()
	if err != nil {
		t.Fatal(err)
	}
	k, err := ParseKey(text)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func sealed(t *testing.T, k, plain []byte) []byte {
	t.Helper()
	var out bytes.Buffer
	n, err := Seal(&out, bytes.NewReader(plain), k)
	if err != nil || n != int64(len(plain)) {
		t.Fatalf("seal: %d %v", n, err)
	}
	return out.Bytes()
}

func TestRoundTripOfEverySize(t *testing.T) {
	k := key(t)
	for _, size := range []int{0, 1, chunkSize - 1, chunkSize, chunkSize + 1, 3*chunkSize + 17} {
		plain := make([]byte, size)
		_, _ = rand.Read(plain)
		box := sealed(t, k, plain)
		if bytes.Contains(box, plain[:min(size, 64)]) && size >= 64 {
			t.Fatalf("%d: plain text inside", size)
		}
		var back bytes.Buffer
		n, err := Open(&back, bytes.NewReader(box), k)
		if err != nil || n != int64(size) || !bytes.Equal(back.Bytes(), plain) {
			t.Fatalf("%d: open %d %v", size, n, err)
		}
	}
}

func TestTamperingTruncationAndWrongKey(t *testing.T) {
	k := key(t)
	plain := make([]byte, 2*chunkSize+100)
	_, _ = rand.Read(plain)
	box := sealed(t, k, plain)
	open := func(b []byte, k []byte) error {
		var sink bytes.Buffer
		_, err := Open(&sink, bytes.NewReader(b), k)
		return err
	}
	if err := open(box, key(t)); !errors.Is(err, ErrWrongKey) {
		t.Fatalf("wrong key: %v", err)
	}
	flipped := bytes.Clone(box)
	flipped[len(flipped)/2] ^= 1
	if err := open(flipped, k); !errors.Is(err, ErrDamaged) {
		t.Fatalf("flipped bit: %v", err)
	}
	// Cut after the first chunk: what is left looks complete chunk by chunk, but the last one is missing.
	first := headerLen + 4 + int(binary.BigEndian.Uint32(box[headerLen:headerLen+4]))
	if err := open(box[:first], k); !errors.Is(err, ErrDamaged) {
		t.Fatalf("truncated: %v", err)
	}
	if err := open(append(bytes.Clone(box), 0), k); !errors.Is(err, ErrDamaged) {
		t.Fatalf("appended: %v", err)
	}
	// Chunks swapped.
	second := first + 4 + int(binary.BigEndian.Uint32(box[first:first+4]))
	swapped := append(append(append(bytes.Clone(box[:headerLen]), box[first:second]...), box[headerLen:first]...), box[second:]...)
	if err := open(swapped, k); !errors.Is(err, ErrDamaged) {
		t.Fatalf("swapped: %v", err)
	}
	if err := open([]byte("not a sealed archive at all, just text"), k); !errors.Is(err, ErrDamaged) {
		t.Fatalf("garbage: %v", err)
	}
	if _, err := ParseKey("short"); err == nil {
		t.Fatal("short key accepted")
	}
}
