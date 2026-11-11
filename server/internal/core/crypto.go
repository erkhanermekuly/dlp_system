package core

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base32"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"golang.org/x/crypto/argon2"
)

// Formats in this file are the ones release 0.5.0 wrote to disk and to the database, so an existing
// installation keeps its passwords, MFA secrets, encrypted evidence and audit chain:
// Argon2id in PHC form, Fernet tokens (AES-128-CBC + HMAC-SHA256), RFC 6238 codes, HMAC-SHA256 audit seals.

const timeLayout = "2006-01-02T15:04:05.000000+00:00"

// Now is the current moment in UTC as stored in every timestamp column. The fixed width keeps text order equal to time order.
func Now() string { return Stamp(time.Now()) }

// Stamp formats a moment the way Now does.
func Stamp(moment time.Time) string { return moment.UTC().Format(timeLayout) }

// ParseTime reads a stored or received ISO 8601 moment. The time zone is required.
func ParseTime(value string) (time.Time, error) {
	value = strings.TrimSpace(value)
	if len(value) > 10 && value[10] == ' ' {
		value = value[:10] + "T" + value[11:]
	}
	return time.Parse(time.RFC3339Nano, value)
}

// UID is a random UUID (version 4).
func UID() string {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		panic(err)
	}
	b[6] = b[6]&0x0f | 0x40
	b[8] = b[8]&0x3f | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}

// IsUUID accepts the canonical 8-4-4-4-12 form.
func IsUUID(value string) bool {
	if len(value) != 36 {
		return false
	}
	for i, r := range value {
		if i == 8 || i == 13 || i == 18 || i == 23 {
			if r != '-' {
				return false
			}
		} else if !strings.ContainsRune("0123456789abcdefABCDEF", r) {
			return false
		}
	}
	return true
}

// Digest is the SHA-256 of a secret in hex: tokens are stored only in this form.
func Digest(value string) string {
	sum := sha256.Sum256([]byte(value))
	return hex.EncodeToString(sum[:])
}

// Token is a URL-safe random secret of n bytes.
func Token(n int) string {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return base64.RawURLEncoding.EncodeToString(b)
}

// SameText compares two secrets in constant time.
func SameText(a, b string) bool { return subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1 }

// HMACHex is HMAC-SHA256 in hex.
func HMACHex(key, message []byte) string {
	mac := hmac.New(sha256.New, key)
	mac.Write(message)
	return hex.EncodeToString(mac.Sum(nil))
}

// ---- canonical JSON ----

// Canonical is the byte form that signatures are computed over: keys sorted, no spaces, text not escaped
// beyond what JSON requires. It equals what release 0.5.0 signed, so its seals still verify.
func Canonical(value any) []byte {
	raw, err := json.Marshal(value)
	if err != nil {
		panic("core.Canonical: " + err.Error())
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber() // numbers keep their written form
	var tree any
	if err := decoder.Decode(&tree); err != nil {
		panic("core.Canonical: " + err.Error())
	}
	var out bytes.Buffer
	writeCanonical(&out, tree)
	return out.Bytes()
}

func writeCanonical(out *bytes.Buffer, value any) {
	switch v := value.(type) {
	case nil:
		out.WriteString("null")
	case bool:
		out.WriteString(strconv.FormatBool(v))
	case json.Number:
		out.WriteString(v.String())
	case string:
		writeCanonicalString(out, v)
	case []any:
		out.WriteByte('[')
		for i, item := range v {
			if i > 0 {
				out.WriteByte(',')
			}
			writeCanonical(out, item)
		}
		out.WriteByte(']')
	case map[string]any:
		keys := make([]string, 0, len(v))
		for key := range v {
			keys = append(keys, key)
		}
		sort.Strings(keys)
		out.WriteByte('{')
		for i, key := range keys {
			if i > 0 {
				out.WriteByte(',')
			}
			writeCanonicalString(out, key)
			out.WriteByte(':')
			writeCanonical(out, v[key])
		}
		out.WriteByte('}')
	}
}

func writeCanonicalString(out *bytes.Buffer, text string) {
	out.WriteByte('"')
	for _, r := range text {
		switch r {
		case '"':
			out.WriteString(`\"`)
		case '\\':
			out.WriteString(`\\`)
		case '\n':
			out.WriteString(`\n`)
		case '\r':
			out.WriteString(`\r`)
		case '\t':
			out.WriteString(`\t`)
		case '\b':
			out.WriteString(`\b`)
		case '\f':
			out.WriteString(`\f`)
		default:
			if r < 0x20 {
				fmt.Fprintf(out, `\u%04x`, r)
			} else {
				out.WriteRune(r)
			}
		}
	}
	out.WriteByte('"')
}

// ---- key files ----

// SecretKey returns the secret named by an environment variable, or the content of its key file
// (variable + "_FILE", by default ./data/<filename>), creating the file on first use.
func SecretKey(env, filename string, fernet bool) ([]byte, error) {
	if value := os.Getenv(env); value != "" {
		return []byte(value), nil
	}
	path := os.Getenv(env + "_FILE")
	if path == "" {
		path = filepath.Join("data", filename)
	}
	return keyFile(path, fernet)
}

func keyFile(path string, fernet bool) ([]byte, error) {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, err
	}
	file, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err == nil {
		fresh := make([]byte, 32)
		if _, err := rand.Read(fresh); err != nil {
			return nil, err
		}
		content := hex.EncodeToString(fresh)
		if fernet {
			content = base64.URLEncoding.EncodeToString(fresh)
		}
		_, err = file.WriteString(content)
		if closeErr := file.Close(); err == nil {
			err = closeErr
		}
		if err != nil {
			return nil, err
		}
	} else if !errors.Is(err, os.ErrExist) {
		return nil, err
	}
	return os.ReadFile(path)
}

// MFAKey is the key that encrypts the MFA secrets of console accounts.
func MFAKey() ([]byte, error) {
	if value := os.Getenv("MFA_ENCRYPTION_KEY"); value != "" {
		return []byte(value), nil
	}
	path := os.Getenv("DLP_KEY_FILE")
	if path == "" {
		path = filepath.Join("data", "mfa.key")
	}
	return keyFile(path, true)
}

// EvidenceKey encrypts incident evidence; AuditKey seals the audit chain.
func EvidenceKey() ([]byte, error) { return SecretKey("DLP_EVIDENCE_KEY", "evidence.key", true) }
func AuditKey() ([]byte, error)    { return SecretKey("DLP_AUDIT_KEY", "audit.key", false) }

// ---- Fernet ----

var errFernet = errors.New("зашифрованное значение повреждено или ключ не подходит")

func fernetKeys(key []byte) (signing, encryption []byte, err error) {
	text := strings.TrimSpace(string(key))
	raw, err := base64.URLEncoding.DecodeString(text)
	if err != nil {
		raw, err = base64.RawURLEncoding.DecodeString(strings.TrimRight(text, "="))
	}
	if err != nil || len(raw) != 32 {
		return nil, nil, errors.New("ключ шифрования должен быть 32 байтами в base64url")
	}
	return raw[:16], raw[16:], nil
}

// Encrypt returns a Fernet token for data.
func Encrypt(key, data []byte) ([]byte, error) {
	signing, encryption, err := fernetKeys(key)
	if err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(encryption)
	if err != nil {
		return nil, err
	}
	padding := aes.BlockSize - len(data)%aes.BlockSize
	padded := append(append([]byte{}, data...), bytes.Repeat([]byte{byte(padding)}, padding)...)
	token := make([]byte, 25, 25+len(padded)+32)
	token[0] = 0x80
	binary.BigEndian.PutUint64(token[1:9], uint64(time.Now().Unix()))
	if _, err := rand.Read(token[9:25]); err != nil {
		return nil, err
	}
	encrypted := make([]byte, len(padded))
	cipher.NewCBCEncrypter(block, token[9:25]).CryptBlocks(encrypted, padded)
	token = append(token, encrypted...)
	mac := hmac.New(sha256.New, signing)
	mac.Write(token)
	token = mac.Sum(token)
	out := make([]byte, base64.URLEncoding.EncodedLen(len(token)))
	base64.URLEncoding.Encode(out, token)
	return out, nil
}

// Decrypt opens a Fernet token.
func Decrypt(key, token []byte) ([]byte, error) {
	signing, encryption, err := fernetKeys(key)
	if err != nil {
		return nil, err
	}
	raw := make([]byte, base64.URLEncoding.DecodedLen(len(token)))
	n, err := base64.URLEncoding.Decode(raw, bytes.TrimSpace(token))
	if err != nil {
		return nil, errFernet
	}
	raw = raw[:n]
	if len(raw) < 25+aes.BlockSize+32 || raw[0] != 0x80 || (len(raw)-25-32)%aes.BlockSize != 0 {
		return nil, errFernet
	}
	body, sum := raw[:len(raw)-32], raw[len(raw)-32:]
	mac := hmac.New(sha256.New, signing)
	mac.Write(body)
	if !hmac.Equal(mac.Sum(nil), sum) {
		return nil, errFernet
	}
	block, err := aes.NewCipher(encryption)
	if err != nil {
		return nil, err
	}
	plain := make([]byte, len(body)-25)
	cipher.NewCBCDecrypter(block, body[9:25]).CryptBlocks(plain, body[25:])
	padding := int(plain[len(plain)-1])
	if padding == 0 || padding > aes.BlockSize || padding > len(plain) {
		return nil, errFernet
	}
	return plain[:len(plain)-padding], nil
}

// ---- passwords ----

// HashPassword returns an Argon2id hash in PHC form (64 MiB, 3 passes, 4 lanes).
func HashPassword(password string) string {
	salt := make([]byte, 16)
	if _, err := rand.Read(salt); err != nil {
		panic(err)
	}
	const memory, passes, lanes = 65536, 3, 4
	sum := argon2.IDKey([]byte(password), salt, passes, memory, lanes, 32)
	return fmt.Sprintf("$argon2id$v=19$m=%d,t=%d,p=%d$%s$%s", memory, passes, lanes, base64.RawStdEncoding.EncodeToString(salt), base64.RawStdEncoding.EncodeToString(sum))
}

// VerifyPassword checks a password against a stored Argon2id hash.
func VerifyPassword(password, stored string) bool {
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

// ---- one-time codes (RFC 6238: SHA-1, 6 digits, 30 seconds) ----

var base32Secret = base32.StdEncoding.WithPadding(base32.NoPadding)

// NewTOTPSecret returns a fresh shared secret in base32.
func NewTOTPSecret() string {
	raw := make([]byte, 20)
	if _, err := rand.Read(raw); err != nil {
		panic(err)
	}
	return base32Secret.EncodeToString(raw)
}

// TOTP is the code of a secret for a moment.
func TOTP(secret string, moment time.Time) (string, error) {
	key, err := base32Secret.DecodeString(strings.ToUpper(strings.TrimRight(strings.ReplaceAll(secret, " ", ""), "=")))
	if err != nil {
		return "", err
	}
	var counter [8]byte
	binary.BigEndian.PutUint64(counter[:], uint64(moment.Unix()/30))
	mac := hmac.New(sha1.New, key)
	mac.Write(counter[:])
	sum := mac.Sum(nil)
	offset := sum[len(sum)-1] & 0x0f
	code := binary.BigEndian.Uint32(sum[offset:offset+4]) & 0x7fffffff % 1000000
	return fmt.Sprintf("%06d", code), nil
}

// VerifyTOTP accepts only the code of the current 30-second step.
func VerifyTOTP(secret, code string) bool {
	want, err := TOTP(secret, time.Now())
	return err == nil && SameText(want, strings.TrimSpace(code))
}

// TOTPURI is the otpauth:// address an authenticator app reads from a QR code.
func TOTPURI(secret, account, issuer string) string {
	return "otpauth://totp/" + url.PathEscape(issuer) + ":" + url.PathEscape(account) + "?secret=" + secret + "&issuer=" + url.PathEscape(issuer)
}

// Truncate cuts text to at most n characters (not bytes).
func Truncate(text string, n int) string {
	if len(text) <= n {
		return text
	}
	if utf8.RuneCountInString(text) <= n {
		return text
	}
	return string([]rune(text)[:n])
}
