package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"time"
)

// TLS of the server itself, for an installation without a gateway in front of it: a pilot in a local network.
// DLP_TLS_CERT_FILE and DLP_TLS_KEY_FILE switch it on. "dlp-server tls-init" makes the files: a certificate
// authority of this installation and a server certificate for the names and addresses the agents will use.
// Agents are given the certificate of the authority (ca.pem), never a key.

func tlsFiles() (certificate, key string) {
	return os.Getenv("DLP_TLS_CERT_FILE"), os.Getenv("DLP_TLS_KEY_FILE")
}

func tlsConfig() *tls.Config { return &tls.Config{MinVersion: tls.VersionTLS12} }

func writePEM(path, kind string, der []byte, mode os.FileMode) error {
	return os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: kind, Bytes: der}), mode)
}

func readPEM(path, kind string) ([]byte, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	block, _ := pem.Decode(data)
	if block == nil || block.Type != kind {
		return nil, fmt.Errorf("%s: %s expected", path, kind)
	}
	return block.Bytes, nil
}

func serial() (*big.Int, error) { return rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 126)) }

// loadOrCreateAuthority returns the certificate authority kept in dir, making it at the first call.
func loadOrCreateAuthority(dir string, now time.Time) (*x509.Certificate, *ecdsa.PrivateKey, bool, error) {
	certPath, keyPath := filepath.Join(dir, "ca.pem"), filepath.Join(dir, "ca.key")
	if der, err := readPEM(certPath, "CERTIFICATE"); err == nil {
		keyDER, err := readPEM(keyPath, "EC PRIVATE KEY")
		if err != nil {
			return nil, nil, false, err
		}
		certificate, err := x509.ParseCertificate(der)
		if err != nil {
			return nil, nil, false, err
		}
		key, err := x509.ParseECPrivateKey(keyDER)
		if err != nil {
			return nil, nil, false, err
		}
		if now.After(certificate.NotAfter.AddDate(0, 0, -30)) {
			return nil, nil, false, errors.New("the certificate authority in " + dir + " expires soon: move the folder away to make a new one, then give the agents the new ca.pem")
		}
		return certificate, key, false, nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, nil, false, err
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, false, err
	}
	number, err := serial()
	if err != nil {
		return nil, nil, false, err
	}
	host, _ := os.Hostname()
	template := &x509.Certificate{
		SerialNumber: number, Subject: pkix.Name{CommonName: "University DLP — центр сертификации установки " + host, Organization: []string{"University DLP"}},
		NotBefore: now.Add(-time.Hour), NotAfter: now.AddDate(5, 0, 0), IsCA: true, BasicConstraintsValid: true, MaxPathLen: 0, MaxPathLenZero: true,
		KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		return nil, nil, false, err
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		return nil, nil, false, err
	}
	if err := writePEM(keyPath, "EC PRIVATE KEY", keyDER, 0o600); err != nil {
		return nil, nil, false, err
	}
	if err := writePEM(certPath, "CERTIFICATE", der, 0o644); err != nil {
		return nil, nil, false, err
	}
	certificate, err := x509.ParseCertificate(der)
	return certificate, key, true, err
}

func namesOf(certificate *x509.Certificate) []string {
	names := append([]string{}, certificate.DNSNames...)
	for _, ip := range certificate.IPAddresses {
		names = append(names, ip.String())
	}
	sort.Strings(names)
	return names
}

// initTLS makes (or keeps) the authority and issues the server certificate for the given names and addresses.
// A server certificate that already covers exactly these names and is not about to expire is kept.
func initTLS(dir string, names []string) error {
	if len(names) == 0 {
		return errors.New("usage: dlp-server tls-init <folder> <name or address>...")
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	now := time.Now()
	authority, authorityKey, created, err := loadOrCreateAuthority(dir, now)
	if err != nil {
		return err
	}
	if created {
		fmt.Println("Создан центр сертификации установки:", filepath.Join(dir, "ca.pem"))
	}
	wanted := []string{}
	template := &x509.Certificate{
		Subject: pkix.Name{CommonName: names[0], Organization: []string{"University DLP"}}, NotBefore: now.Add(-time.Hour), NotAfter: now.AddDate(0, 0, 397),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, BasicConstraintsValid: true,
	}
	for _, name := range names {
		name = strings.TrimSpace(name)
		if name == "" || slices.Contains(wanted, strings.ToLower(name)) {
			continue
		}
		if ip := net.ParseIP(name); ip != nil {
			template.IPAddresses = append(template.IPAddresses, ip)
			wanted = append(wanted, ip.String())
		} else {
			template.DNSNames = append(template.DNSNames, strings.ToLower(name))
			wanted = append(wanted, strings.ToLower(name))
		}
	}
	sort.Strings(wanted)
	certPath, keyPath := filepath.Join(dir, "server.pem"), filepath.Join(dir, "server.key")
	if der, err := readPEM(certPath, "CERTIFICATE"); err == nil {
		if current, err := x509.ParseCertificate(der); err == nil && slices.Equal(namesOf(current), wanted) && now.Before(current.NotAfter.AddDate(0, 0, -30)) &&
			current.CheckSignatureFrom(authority) == nil {
			if _, err := os.Stat(keyPath); err == nil {
				fmt.Println("Сертификат сервера действует до", current.NotAfter.Format("02.01.2006"), "для:", strings.Join(wanted, ", "))
				return nil
			}
		}
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return err
	}
	if template.SerialNumber, err = serial(); err != nil {
		return err
	}
	der, err := x509.CreateCertificate(rand.Reader, template, authority, &key.PublicKey, authorityKey)
	if err != nil {
		return err
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		return err
	}
	if err := writePEM(keyPath, "EC PRIVATE KEY", keyDER, 0o600); err != nil {
		return err
	}
	// The server presents its certificate followed by the authority's, so a client that trusts the authority can build the chain.
	chain := append(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: authority.Raw})...)
	if err := os.WriteFile(certPath, chain, 0o644); err != nil {
		return err
	}
	fmt.Println("Выпущен сертификат сервера до", template.NotAfter.Format("02.01.2006"), "для:", strings.Join(wanted, ", "))
	return nil
}
