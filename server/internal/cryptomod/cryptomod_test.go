package cryptomod

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"go/parser"
	"go/token"
	"io/fs"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// transport is what may stay outside the module: TLS and the parsing of X.509 certificates.
var transport = map[string]bool{"crypto": true, "crypto/tls": true, "crypto/x509": true, "crypto/x509/pkix": true}

// tlsFiles make the TLS certificates of the server itself; TLS is the transport, outside the module (see the package comment).
var tlsFiles = map[string]bool{filepath.Join("cmd", "dlp-server", "tls.go"): true}

// TestAlgorithmsOnlyHere checks SC-07: no package of the server but this one calls a cryptographic algorithm.
func TestAlgorithmsOnlyHere(t *testing.T) {
	root := filepath.Join("..", "..")
	files := token.NewFileSet()
	err := filepath.WalkDir(root, func(path string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if entry.IsDir() {
			if name := entry.Name(); name == "cryptomod" || name == "contract" || name == "testdata" || strings.HasPrefix(name, ".") {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return nil
		}
		relative, _ := filepath.Rel(root, path)
		parsed, err := parser.ParseFile(files, path, nil, parser.ImportsOnly)
		if err != nil {
			return err
		}
		for _, spec := range parsed.Imports {
			name, _ := strconv.Unquote(spec.Path.Value)
			algorithm := strings.HasPrefix(name, "crypto/") || strings.HasPrefix(name, "golang.org/x/crypto")
			if algorithm && !transport[name] && !tlsFiles[relative] {
				t.Errorf("%s imports %s: cryptographic algorithms are called only through internal/cryptomod", relative, name)
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

func TestBuiltinFormats(t *testing.T) {
	if got := hex.EncodeToString(Sum([]byte("test"))); got != "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08" {
		t.Fatalf("digest: %s", got)
	}
	// RFC 4231, test case 2.
	if got := hex.EncodeToString(MAC([]byte("Jefe"), []byte("what do ya want for nothing?"))); got != "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843" {
		t.Fatalf("mac: %s", got)
	}
	key := RandomBytes(32)
	aead, err := Current().AEAD(key)
	if err != nil {
		t.Fatal(err)
	}
	nonce := RandomBytes(aead.NonceSize())
	sealed := aead.Seal(nil, nonce, []byte("запись"), []byte("ключ"))
	if plain, err := aead.Open(nil, nonce, sealed, []byte("ключ")); err != nil || string(plain) != "запись" {
		t.Fatalf("aead: %q %v", plain, err)
	}
	if _, err := aead.Open(nil, nonce, sealed, []byte("другой")); err == nil {
		t.Fatal("aead accepted another binding")
	}
	stored := Current().HashPassword("пароль-администратора", RandomBytes(16))
	if !strings.HasPrefix(stored, "$argon2id$v=19$m=65536,t=3,p=4$") || !Current().VerifyPassword("пароль-администратора", stored) || Current().VerifyPassword("другой", stored) {
		t.Fatalf("password: %s", stored)
	}
	signer, err := Current().NewSigningKey()
	if err != nil {
		t.Fatal(err)
	}
	digest := Sum([]byte("manifest"))
	signature, err := signer.Sign(Random(), digest, nil)
	if err != nil || !Current().Verify(signer.Public(), digest, signature) || Current().Verify(signer.Public(), Sum([]byte("other")), signature) {
		t.Fatalf("signature: %v", err)
	}
	der, err := Current().MarshalSigningKey(signer)
	if err != nil {
		t.Fatal(err)
	}
	back, err := Current().ParseSigningKey(der)
	if err != nil || !Current().Verify(back.Public(), digest, signature) {
		t.Fatalf("stored key: %v", err)
	}
	// PBKDF2-HMAC-SHA256, the vector the agent checks the removal password with (RFC 7914, section 11).
	derived, err := Current().DeriveKey([]byte("passwd"), []byte("salt"), 1, 64)
	if err != nil || hex.EncodeToString(derived)[:32] != "55ac046e56e3089fec1691c22544b605" {
		t.Fatalf("derive: %x %v", derived, err)
	}
	uuid := NameUUIDDigest(bytes.Repeat([]byte{1}, 16), "name")
	if len(uuid) != 16 {
		t.Fatal("uuid digest")
	}
	_ = sha256.Size
}

func TestFernetRoundTrip(t *testing.T) {
	key := []byte("cw_0x689RpI-jtRR7oE8h_eQsKImvJapLeSbXpwF4e4=")
	token, err := FernetEncrypt(key, []byte("секрет MFA"))
	if err != nil {
		t.Fatal(err)
	}
	if plain, err := FernetDecrypt(key, token); err != nil || string(plain) != "секрет MFA" {
		t.Fatalf("%q %v", plain, err)
	}
	token[len(token)/2] ^= 1
	if _, err := FernetDecrypt(key, token); err == nil {
		t.Fatal("a changed token was opened")
	}
}

func TestSelectUnknownProvider(t *testing.T) {
	t.Setenv("DLP_CRYPTO_PROVIDER", "gost-certified")
	if err := Select(); err == nil || !strings.Contains(err.Error(), "builtin") {
		t.Fatalf("an unknown provider must be refused with the list of known ones: %v", err)
	}
	t.Setenv("DLP_CRYPTO_PROVIDER", "")
	if err := Select(); err != nil || Current().Name() != "builtin" {
		t.Fatalf("default provider: %v", err)
	}
}
