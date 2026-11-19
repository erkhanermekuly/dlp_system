package core

import (
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"os"
	"strings"
	"time"

	"universitydlp/internal/cryptomod"
)

// Licence keys of the product (ТЗ 2.1, LC-05): a licence is signed by the vendor (ECDSA P-256, deployment/sign-license.py)
// and checked offline against DLP_LICENSE_PUBLIC_KEY. It names the licensee, how many agents may be registered and until
// when. Past the number or the term, new computers are not registered; the agents already registered go on protecting —
// a licence never switches protection off. Without a licence the installation is unlimited unless DLP_LICENSE_REQUIRED
// is "true" (a build for other organisations).

// License is the signed part of a licence file.
type License struct {
	ID        string `json:"id"`
	Licensee  string `json:"licensee"`
	MaxAgents int    `json:"max_agents"`
	IssuedAt  string `json:"issued_at"`  // YYYY-MM-DD
	ExpiresAt string `json:"expires_at"` // YYYY-MM-DD, the last day it is valid
}

// LicenseFile is what the vendor hands over: the licence and the signature of its canonical JSON (base64 DER).
type LicenseFile struct {
	License   M      `json:"license"`
	Signature string `json:"signature"`
}

const licenseSetting = "license"

// LicenseKeyConfigured tells whether licences can be checked at all.
func LicenseKeyConfigured() bool { return strings.TrimSpace(os.Getenv("DLP_LICENSE_PUBLIC_KEY")) != "" }

// LicenseRequired tells whether this build refuses to register agents without a valid licence.
func LicenseRequired() bool {
	return strings.EqualFold(strings.TrimSpace(os.Getenv("DLP_LICENSE_REQUIRED")), "true")
}

// VerifyLicense checks the signature of a licence file and reads it.
func VerifyLicense(text string) (*License, error) {
	public := os.Getenv("DLP_LICENSE_PUBLIC_KEY")
	if strings.TrimSpace(public) == "" {
		return nil, Fail(http.StatusConflict, "Ключ проверки лицензий не задан: настройте DLP_LICENSE_PUBLIC_KEY (ECDSA P-256 PEM)")
	}
	invalid := Invalid("license", "Файл лицензии повреждён или подписан не тем ключом")
	decoder := json.NewDecoder(strings.NewReader(text))
	decoder.UseNumber() // the signature covers numbers exactly as they are written
	var file LicenseFile
	if err := decoder.Decode(&file); err != nil || file.License == nil || file.Signature == "" || strings.ContainsAny(file.Signature, "\r\n") {
		return nil, invalid
	}
	block, _ := pem.Decode([]byte(public))
	if block == nil {
		return nil, invalid
	}
	key, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil || !cryptomod.Current().AcceptsPublicKey(key) {
		return nil, invalid
	}
	signature, err := base64.StdEncoding.DecodeString(file.Signature)
	if err != nil || !cryptomod.Current().Verify(key, cryptomod.Sum(Canonical(file.License)), signature) {
		return nil, invalid
	}
	var license License
	if err := json.Unmarshal(Canonical(file.License), &license); err != nil {
		return nil, invalid
	}
	_, issued := time.Parse("2006-01-02", license.IssuedAt)
	_, expires := time.Parse("2006-01-02", license.ExpiresAt)
	if license.ID == "" || strings.TrimSpace(license.Licensee) == "" || license.MaxAgents < 1 || issued != nil || expires != nil {
		return nil, invalid
	}
	return &license, nil
}

// InstalledLicense is the licence in force, nil when none was installed.
func InstalledLicense(t *Tx) (*License, error) {
	stored, found, err := GetSetting(t, licenseSetting)
	if err != nil || !found {
		return nil, err
	}
	var license License
	if err := stored.Decode(&license); err != nil || license.ID == "" {
		return nil, err
	}
	return &license, nil
}

// InstallLicense keeps a verified licence in force.
func InstallLicense(t *Tx, license *License) error { return PutSetting(t, licenseSetting, license) }

// RegisteredAgents is how many computers count against a licence: registered and not disabled.
func RegisteredAgents(t *Tx) (int, error) {
	return Scalar[int](t, "SELECT count(*) FROM endpoints WHERE registered=? AND enabled=?", true, true)
}

// LicenseExpired tells whether the licence is past its last day (in UTC).
func (l *License) Expired(now time.Time) bool {
	last, err := time.Parse("2006-01-02", l.ExpiresAt)
	return err != nil || now.UTC().After(last.Add(24*time.Hour))
}

// LicenseAllowsEnrollment refuses a new computer past the number or the term of the licence.
func LicenseAllowsEnrollment(t *Tx) error {
	license, err := InstalledLicense(t)
	if err != nil {
		return err
	}
	if license == nil {
		if LicenseRequired() {
			return Fail(http.StatusForbidden, "Лицензия не установлена: новые компьютеры не регистрируются")
		}
		return nil
	}
	if license.Expired(time.Now()) {
		return Fail(http.StatusForbidden, "Срок лицензии истёк: новые компьютеры не регистрируются, уже установленные агенты продолжают работать")
	}
	count, err := RegisteredAgents(t)
	if err != nil {
		return err
	}
	if count >= license.MaxAgents {
		return Fail(http.StatusForbidden, "Лицензия рассчитана на это число агентов: новые компьютеры не регистрируются")
	}
	return nil
}
