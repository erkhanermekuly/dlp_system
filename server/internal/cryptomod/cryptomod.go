// Package cryptomod is the cryptographic module of University DLP (ТЗ, SC-07). Every protective operation of the
// server and of its tools goes through the Provider in force: random numbers for keys and tokens, the integrity
// digest of stored data and evidence, keyed integrity (the audit chain), encryption of what the server stores
// (evidence, screen recordings, secrets), password hashing, key derivation, signing keys and signature checks.
// No other package of the server calls a cryptographic algorithm directly (TestAlgorithmsOnlyHere checks it), so at
// stage 2 a module certified under СТ РК 1073-2007 is connected by registering one more Provider and naming it in
// DLP_CRYPTO_PROVIDER — without changes elsewhere.
//
// Outside this interface stay only the transport (TLS of the server and its clients, done by crypto/tls and, in the
// network installation, by the gateway, where a certified TLS implementation is put) and the parsing of X.509
// certificates. Some formats are fixed by their counterpart and are kept by the built-in provider as they are:
// one-time codes of authenticator apps (RFC 6238, HMAC-SHA1), tokens written by release 0.5.0 (Fernet) and what the
// agent computes on its side (SHA-256 of files, HMAC-SHA256 of reference data, PBKDF2 of the removal password). A
// replacement provider either implements these identically or comes together with a new version of the agent.
package cryptomod

import (
	"crypto"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"fmt"
	"hash"
	"io"
	"math/big"
	"os"
	"sort"
	"strings"
	"sync"

	"golang.org/x/crypto/argon2"
)

// Provider is a cryptographic module.
type Provider interface {
	// Name identifies the module ("builtin").
	Name() string
	// Algorithms describes, for diagnostics and documentation, which algorithm serves each purpose.
	Algorithms() map[string]string
	// Random is the source of random numbers for keys, nonces, salts and tokens.
	Random() io.Reader
	// Digest is the integrity digest of stored data: evidence, recordings, files, revisions.
	Digest() hash.Hash
	// Keyed is keyed integrity (MAC) under a secret key: the audit chain, signed notifications, reference data.
	Keyed(key []byte) hash.Hash
	// OneTimeCode is the MAC of one-time codes for authenticator apps (RFC 6238 fixes HMAC-SHA1).
	OneTimeCode(key []byte) hash.Hash
	// AEAD is authenticated encryption of stored objects under a 32-byte key.
	AEAD(key []byte) (cipher.AEAD, error)
	// BlockCipher is the block cipher of the token format of release 0.5.0 (see core.Encrypt).
	BlockCipher(key []byte) (cipher.Block, error)
	// HashPassword and VerifyPassword keep the passwords of console accounts (format of the string is the provider's).
	HashPassword(password string, salt []byte) string
	VerifyPassword(password, stored string) bool
	// DeriveKey derives a key from a password (the removal password of agents, checked by the agent offline).
	DeriveKey(password, salt []byte, iterations, length int) ([]byte, error)
	// NewSigningKey makes a key for signatures (certificate authorities of the installation).
	NewSigningKey() (crypto.Signer, error)
	// MarshalSigningKey and ParseSigningKey store a signing key (sealed by the caller).
	MarshalSigningKey(key crypto.Signer) ([]byte, error)
	ParseSigningKey(der []byte) (crypto.Signer, error)
	// AcceptsPublicKey says whether signatures by this public key can be checked (keys of agents, publishers).
	AcceptsPublicKey(key crypto.PublicKey) bool
	// Verify checks a signature over a digest made by Digest.
	Verify(key crypto.PublicKey, digest, signature []byte) bool
}

var (
	mu        sync.RWMutex
	current   Provider = Builtin{}
	providers          = map[string]func() (Provider, error){"builtin": func() (Provider, error) { return Builtin{}, nil }}
)

// Register adds a provider that DLP_CRYPTO_PROVIDER may name (from the init of its package).
func Register(name string, open func() (Provider, error)) {
	mu.Lock()
	defer mu.Unlock()
	providers[name] = open
}

// Use replaces the provider in force; called once at start-up.
func Use(provider Provider) {
	mu.Lock()
	defer mu.Unlock()
	current = provider
}

// Current is the provider in force.
func Current() Provider {
	mu.RLock()
	defer mu.RUnlock()
	return current
}

// Select applies DLP_CRYPTO_PROVIDER ("builtin" by default).
func Select() error {
	name := strings.ToLower(strings.TrimSpace(os.Getenv("DLP_CRYPTO_PROVIDER")))
	if name == "" {
		name = "builtin"
	}
	mu.RLock()
	open, known := providers[name]
	names := make([]string, 0, len(providers))
	for key := range providers {
		names = append(names, key)
	}
	mu.RUnlock()
	if !known {
		sort.Strings(names)
		return fmt.Errorf("DLP_CRYPTO_PROVIDER=%s: такого криптографического модуля нет (есть: %s)", name, strings.Join(names, ", "))
	}
	provider, err := open()
	if err != nil {
		return err
	}
	Use(provider)
	return nil
}

// ---- shorthands over the provider in force ----

// Read fills b with random bytes; a failing source of randomness stops the program, as nothing safe can follow.
func Read(b []byte) {
	if _, err := io.ReadFull(Current().Random(), b); err != nil {
		panic("cryptomod: random source failed: " + err.Error())
	}
}

// RandomBytes returns n random bytes.
func RandomBytes(n int) []byte {
	b := make([]byte, n)
	Read(b)
	return b
}

// Random is the source of random numbers in force (for APIs that take an io.Reader).
func Random() io.Reader { return Current().Random() }

// Sum is the integrity digest of data.
func Sum(data []byte) []byte {
	h := Current().Digest()
	h.Write(data)
	return h.Sum(nil)
}

// NewDigest starts an integrity digest of a stream.
func NewDigest() hash.Hash { return Current().Digest() }

// MAC is the keyed integrity of a message.
func MAC(key, message []byte) []byte {
	h := Current().Keyed(key)
	h.Write(message)
	return h.Sum(nil)
}

// NewMAC starts a keyed integrity of a stream.
func NewMAC(key []byte) hash.Hash { return Current().Keyed(key) }

// NameUUIDDigest is the first 16 bytes of the digest of a name-based UUID, version 5 (RFC 4122 fixes SHA-1): an
// identifier derived from a name, not a protection. The caller sets the version and variant bits.
func NameUUIDDigest(namespace []byte, name string) []byte {
	h := sha1.New()
	h.Write(namespace)
	h.Write([]byte(name))
	return h.Sum(nil)[:16]
}

// SerialNumber is a random serial number of a certificate (126 bits).
func SerialNumber() (*big.Int, error) {
	return rand.Int(Random(), new(big.Int).Lsh(big.NewInt(1), 126))
}

// Equal compares secrets (codes, MACs, tokens) in constant time.
func Equal(a, b []byte) bool { return subtle.ConstantTimeCompare(a, b) == 1 }

// ---- the built-in provider ----

// Builtin is the module built into the server: the Go standard library and golang.org/x/crypto.
type Builtin struct{}

func (Builtin) Name() string { return "builtin" }

func (Builtin) Algorithms() map[string]string {
	return map[string]string{
		"random": "ГСЧ операционной системы (crypto/rand)", "digest": "SHA-256", "mac": "HMAC-SHA256", "one_time_codes": "HMAC-SHA1 (RFC 6238)",
		"encryption": "AES-256-GCM", "legacy_tokens": "Fernet: AES-128-CBC + HMAC-SHA256", "passwords": "Argon2id",
		"key_derivation": "PBKDF2-HMAC-SHA256", "signatures": "ECDSA P-256 с SHA-256",
	}
}

func (Builtin) Random() io.Reader                            { return rand.Reader }
func (Builtin) Digest() hash.Hash                            { return sha256.New() }
func (Builtin) Keyed(key []byte) hash.Hash                   { return hmac.New(sha256.New, key) }
func (Builtin) OneTimeCode(key []byte) hash.Hash             { return hmac.New(sha1.New, key) }
func (Builtin) BlockCipher(key []byte) (cipher.Block, error) { return aes.NewCipher(key) }

func (Builtin) AEAD(key []byte) (cipher.AEAD, error) {
	if len(key) != 32 {
		return nil, errors.New("cryptomod: the key of encryption must be 32 bytes")
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

// HashPassword is Argon2id in PHC form (64 MiB, 3 passes, 4 lanes), the form release 0.5.0 stored.
func (Builtin) HashPassword(password string, salt []byte) string {
	const memory, passes, lanes = 65536, 3, 4
	sum := argon2.IDKey([]byte(password), salt, passes, memory, lanes, 32)
	return fmt.Sprintf("$argon2id$v=19$m=%d,t=%d,p=%d$%s$%s", memory, passes, lanes, base64.RawStdEncoding.EncodeToString(salt), base64.RawStdEncoding.EncodeToString(sum))
}

func (Builtin) VerifyPassword(password, stored string) bool {
	parts := strings.Split(stored, "$")
	if len(parts) != 6 || parts[1] != "argon2id" {
		return false
	}
	var memory, passes uint32
	var lanes uint8
	if _, err := fmt.Sscanf(parts[3], "m=%d,t=%d,p=%d", &memory, &passes, &lanes); err != nil || memory > 1<<21 || passes > 16 || lanes == 0 {
		return false
	}
	salt, err := base64.RawStdEncoding.DecodeString(strings.TrimRight(parts[4], "="))
	if err != nil {
		return false
	}
	want, err := base64.RawStdEncoding.DecodeString(strings.TrimRight(parts[5], "="))
	if err != nil || len(want) == 0 {
		return false
	}
	got := argon2.IDKey([]byte(password), salt, passes, memory, lanes, uint32(len(want)))
	return subtle.ConstantTimeCompare(got, want) == 1
}

func (Builtin) DeriveKey(password, salt []byte, iterations, length int) ([]byte, error) {
	return pbkdf2.Key(sha256.New, string(password), salt, iterations, length)
}

func (Builtin) NewSigningKey() (crypto.Signer, error) {
	return ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
}

func (Builtin) MarshalSigningKey(key crypto.Signer) ([]byte, error) {
	if ec, ok := key.(*ecdsa.PrivateKey); ok {
		return x509.MarshalECPrivateKey(ec) // the form the server stored before the module existed
	}
	return x509.MarshalPKCS8PrivateKey(key)
}

func (Builtin) ParseSigningKey(der []byte) (crypto.Signer, error) {
	if key, err := x509.ParseECPrivateKey(der); err == nil {
		return key, nil
	}
	parsed, err := x509.ParsePKCS8PrivateKey(der)
	if err != nil {
		return nil, err
	}
	signer, ok := parsed.(crypto.Signer)
	if !ok {
		return nil, errors.New("cryptomod: the stored key cannot sign")
	}
	return signer, nil
}

func (Builtin) AcceptsPublicKey(key crypto.PublicKey) bool {
	ec, ok := key.(*ecdsa.PublicKey)
	return ok && ec.Curve == elliptic.P256()
}

func (b Builtin) Verify(key crypto.PublicKey, digest, signature []byte) bool {
	if !b.AcceptsPublicKey(key) {
		return false
	}
	return ecdsa.VerifyASN1(key.(*ecdsa.PublicKey), digest, signature)
}
