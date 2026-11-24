package core

import (
	"bytes"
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

	"universitydlp/internal/cryptomod"
)

// Formats in this file are the ones release 0.5.0 wrote to disk and to the database, so an existing
// installation keeps its passwords, MFA secrets, encrypted evidence and audit chain:
// Argon2id in PHC form, Fernet tokens (AES-128-CBC + HMAC-SHA256), RFC 6238 codes, HMAC-SHA256 audit seals.
// The algorithms themselves are those of the cryptographic module in force (internal/cryptomod, ТЗ SC-07).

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
	cryptomod.Read(b[:])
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
	return hex.EncodeToString(cryptomod.Sum([]byte(value)))
}

// Token is a URL-safe random secret of n bytes.
func Token(n int) string {
	return base64.RawURLEncoding.EncodeToString(cryptomod.RandomBytes(n))
}

// SameText compares two secrets in constant time.
func SameText(a, b string) bool { return cryptomod.Equal([]byte(a), []byte(b)) }

// HMACHex is the keyed integrity (HMAC-SHA256 with the built-in module) in hex.
func HMACHex(key, message []byte) string { return hex.EncodeToString(cryptomod.MAC(key, message)) }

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
		// SC-05: with a vault, the key is in the vault and never in a file of the server.
		if name := vaultName(env); name != "" && VaultConfigured() {
			return vaultKey(name, fernet)
		}
		path = filepath.Join("data", filename)
	}
	return keyFile(path, fernet)
}

// vaultName is the name in the vault of the secret an environment variable gives.
func vaultName(env string) string {
	for name, variable := range SecretNames {
		if variable == env {
			return name
		}
	}
	return ""
}

func keyFile(path string, fernet bool) ([]byte, error) {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, err
	}
	file, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err == nil {
		fresh := cryptomod.RandomBytes(32)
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
		if VaultConfigured() {
			return vaultKey("mfa_key", true)
		}
		path = filepath.Join("data", "mfa.key")
	}
	return keyFile(path, true)
}

// EvidenceKey encrypts incident evidence; AuditKey seals the audit chain.
func EvidenceKey() ([]byte, error) { return SecretKey("DLP_EVIDENCE_KEY", "evidence.key", true) }
func AuditKey() ([]byte, error)    { return SecretKey("DLP_AUDIT_KEY", "audit.key", false) }

// ---- encryption of stored values (Fernet tokens, see cryptomod) ----

// Encrypt returns a Fernet token for data.
func Encrypt(key, data []byte) ([]byte, error) { return cryptomod.FernetEncrypt(key, data) }

// Decrypt opens a Fernet token.
func Decrypt(key, token []byte) ([]byte, error) { return cryptomod.FernetDecrypt(key, token) }

// ---- passwords ----

// HashPassword returns the stored form of a password (Argon2id in PHC form with the built-in module).
func HashPassword(password string) string {
	return cryptomod.Current().HashPassword(password, cryptomod.RandomBytes(16))
}

// VerifyPassword checks a password against its stored form.
func VerifyPassword(password, stored string) bool {
	return cryptomod.Current().VerifyPassword(password, stored)
}

// ---- one-time codes (RFC 6238: SHA-1, 6 digits, 30 seconds) ----

var base32Secret = base32.StdEncoding.WithPadding(base32.NoPadding)

// NewTOTPSecret returns a fresh shared secret in base32.
func NewTOTPSecret() string {
	return base32Secret.EncodeToString(cryptomod.RandomBytes(20))
}

// TOTP is the code of a secret for a moment.
func TOTP(secret string, moment time.Time) (string, error) {
	return totpOfStep(secret, TOTPStep(moment))
}

// TOTPStep is the number of the 30-second step a moment falls in.
func TOTPStep(moment time.Time) int64 { return moment.Unix() / 30 }

func totpOfStep(secret string, step int64) (string, error) {
	key, err := base32Secret.DecodeString(strings.ToUpper(strings.TrimRight(strings.ReplaceAll(secret, " ", ""), "=")))
	if err != nil {
		return "", err
	}
	var counter [8]byte
	binary.BigEndian.PutUint64(counter[:], uint64(step))
	mac := cryptomod.Current().OneTimeCode(key)
	mac.Write(counter[:])
	sum := mac.Sum(nil)
	offset := sum[len(sum)-1] & 0x0f
	code := binary.BigEndian.Uint32(sum[offset:offset+4]) & 0x7fffffff % 1000000
	return fmt.Sprintf("%06d", code), nil
}

// VerifyTOTP checks a code against the current 30-second step and the one before it (RFC 6238, 5.2): a code typed in
// the last seconds of its step, or read off a phone whose clock is a little behind, is still accepted. It returns the
// step that matched, 0 when none did. The caller accepts it only when it is later than the last step used (users.
// last_totp) and stores it, so that a code works once.
func VerifyTOTP(secret, code string) int64 { return verifyTOTPAt(secret, code, time.Now()) }

func verifyTOTPAt(secret, code string, moment time.Time) int64 {
	code = strings.TrimSpace(code)
	current := TOTPStep(moment)
	for _, step := range []int64{current, current - 1} {
		if want, err := totpOfStep(secret, step); err == nil && SameText(want, code) {
			return step
		}
	}
	return 0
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

// SelectCryptoProvider applies DLP_CRYPTO_PROVIDER: the cryptographic module the server works with (ТЗ SC-07).
func SelectCryptoProvider() error { return cryptomod.Select() }

// CryptoDescription says which module is in force and which algorithm serves each purpose (diagnostics).
func CryptoDescription() M {
	provider := cryptomod.Current()
	algorithms := M{}
	for purpose, algorithm := range provider.Algorithms() {
		algorithms[purpose] = algorithm
	}
	return M{"provider": provider.Name(), "algorithms": algorithms}
}
