package core

import (
	"crypto"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"

	"universitydlp/internal/cryptomod"
)

// Mutual TLS of the agents (ТЗ 2.1, AG-03). After enrolment an agent makes a key of its own (in the TPM of the
// computer when there is one) and asks for a certificate; the server signs it with the certificate authority of the
// agents and remembers its fingerprint. From then on the agent presents the certificate on every TLS connection:
// to the encrypted address of the server itself (DLP_TLS_LISTEN) or to the gateway in front of it, which hands the
// verified certificate on (X-SSL-Client-Verify, X-SSL-Client-Cert). The mode «agent_mtls» decides:
//
//	off        certificates are not looked at
//	optional   a certificate presented must be the one of this agent; an agent without one is still served
//	required   every agent request carries the certificate of its agent; only the first issue of a certificate
//	           (with the token of the agent) and plain loopback in the local profile are exempt
//
// The key of the authority is kept in the settings sealed with the key of the evidence, never in clear.

const agentCASetting = "agent_ca"

// AgentCertificateDays is how long a certificate of an agent is valid; the agent renews it 30 days before the end.
const AgentCertificateDays = 365

type agentAuthority struct {
	Certificate *x509.Certificate
	Key         crypto.Signer
	PEM         string
}

var (
	authorityMu    sync.Mutex
	authorityCache *agentAuthority
)

// AgentCA returns the certificate authority of the agents, making it at the first call.
func AgentCA(t *Tx) (*agentAuthority, error) {
	authorityMu.Lock()
	defer authorityMu.Unlock()
	if authorityCache != nil {
		return authorityCache, nil
	}
	sealing, err := EvidenceKey()
	if err != nil {
		return nil, err
	}
	raw, found, err := GetSetting(t, agentCASetting)
	if err != nil {
		return nil, err
	}
	var stored struct {
		Certificate string `json:"certificate"`
		Key         string `json:"key"`
	}
	if found {
		_ = raw.Decode(&stored)
	}
	if stored.Certificate != "" && stored.Key != "" {
		block, _ := pem.Decode([]byte(stored.Certificate))
		if block == nil {
			return nil, errors.New("agent_ca: damaged certificate")
		}
		certificate, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, err
		}
		keyDER, err := Decrypt(sealing, []byte(stored.Key))
		if err != nil {
			return nil, errors.New("agent_ca: the key cannot be opened (was the evidence key replaced?)")
		}
		key, err := cryptomod.Current().ParseSigningKey(keyDER)
		if err != nil {
			return nil, err
		}
		authorityCache = &agentAuthority{certificate, key, stored.Certificate}
		return authorityCache, nil
	}
	key, err := cryptomod.Current().NewSigningKey()
	if err != nil {
		return nil, err
	}
	number, err := cryptomod.SerialNumber()
	if err != nil {
		return nil, err
	}
	now := time.Now()
	template := &x509.Certificate{
		SerialNumber: number, Subject: pkix.Name{CommonName: "University DLP — центр сертификации агентов", Organization: []string{"University DLP"}},
		NotBefore: now.Add(-time.Hour), NotAfter: now.AddDate(10, 0, 0), IsCA: true, BasicConstraintsValid: true, MaxPathLen: 0, MaxPathLenZero: true,
		KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}
	der, err := x509.CreateCertificate(cryptomod.Random(), template, template, key.Public(), key)
	if err != nil {
		return nil, err
	}
	keyDER, err := cryptomod.Current().MarshalSigningKey(key)
	if err != nil {
		return nil, err
	}
	sealed, err := Encrypt(sealing, keyDER)
	if err != nil {
		return nil, err
	}
	certificatePEM := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
	if err := PutSetting(t, agentCASetting, M{"certificate": certificatePEM, "key": string(sealed)}); err != nil {
		return nil, err
	}
	certificate, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, err
	}
	authorityCache = &agentAuthority{certificate, key, certificatePEM}
	return authorityCache, nil
}

// AgentCAPool is the authority as a pool, for the TLS listener of the server.
func AgentCAPool(t *Tx) (*x509.CertPool, error) {
	authority, err := AgentCA(t)
	if err != nil {
		return nil, err
	}
	pool := x509.NewCertPool()
	pool.AddCert(authority.Certificate)
	return pool, nil
}

// IssueAgentCertificate signs the certificate request of an agent: client authentication only, the endpoint id
// as its name. Returns the certificate in PEM, its fingerprint and when it ends.
func IssueAgentCertificate(t *Tx, endpoint *Endpoint, requestDER []byte) (string, string, string, error) {
	request, err := x509.ParseCertificateRequest(requestDER)
	if err != nil || request.CheckSignature() != nil {
		return "", "", "", Invalid("csr", "Неверный запрос сертификата")
	}
	if request.PublicKeyAlgorithm != x509.ECDSA && request.PublicKeyAlgorithm != x509.RSA {
		return "", "", "", Invalid("csr", "Ключ должен быть ECDSA или RSA")
	}
	authority, err := AgentCA(t)
	if err != nil {
		return "", "", "", err
	}
	number, err := cryptomod.SerialNumber()
	if err != nil {
		return "", "", "", err
	}
	now := time.Now()
	template := &x509.Certificate{
		SerialNumber: number, Subject: pkix.Name{CommonName: endpoint.ID, Organization: []string{"University DLP agent"}, OrganizationalUnit: []string{Truncate(endpoint.Hostname, 60)}},
		NotBefore: now.Add(-time.Hour), NotAfter: now.AddDate(0, 0, AgentCertificateDays),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}, BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(cryptomod.Random(), template, authority.Certificate, request.PublicKey, authority.Key)
	if err != nil {
		return "", "", "", err
	}
	sum := cryptomod.Sum(der)
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})), hex.EncodeToString(sum[:]), Stamp(template.NotAfter), nil
}

// initializeAgentMTLS sets the default for a newly bootstrapped database. An explicit stored choice takes precedence.
func initializeAgentMTLS(t *Tx) error {
	switch os.Getenv("DLP_AGENT_MTLS_DEFAULT") {
	case "", "optional":
		return nil
	case "required":
		_, found, err := GetSetting(t, "agent_mtls")
		if err != nil || found {
			return err
		}
		return PutSetting(t, "agent_mtls", "required")
	default:
		return errors.New("DLP_AGENT_MTLS_DEFAULT must be required or optional")
	}
}

// AgentMTLSMode is «off», «optional» or «required». An unset value is optional for existing and local installations.
func AgentMTLSMode(t *Tx) (string, error) {
	raw, found, err := GetSetting(t, "agent_mtls")
	if err != nil || !found {
		return "optional", err
	}
	var mode string
	if raw.Decode(&mode) != nil || (mode != "off" && mode != "required") {
		return "optional", nil
	}
	return mode, nil
}

// presentedCertificate is the client certificate of a request, verified against the authority of the agents: from
// the TLS connection itself, or from a trusted gateway that verified it. Empty when none was presented.
func presentedCertificate(c *Ctx) (fingerprint string, presented bool, err error) {
	var der []byte
	if c.R.TLS != nil && len(c.R.TLS.PeerCertificates) > 0 {
		der = c.R.TLS.PeerCertificates[0].Raw
	} else if c.App.Cfg.TrustProxy && c.R.Header.Get("X-SSL-Client-Verify") == "SUCCESS" {
		text, err := url.QueryUnescape(c.R.Header.Get("X-SSL-Client-Cert"))
		if err != nil {
			return "", true, Fail(http.StatusUnauthorized, "Сертификат агента не прочитан")
		}
		block, _ := pem.Decode([]byte(text))
		if block == nil {
			return "", true, Fail(http.StatusUnauthorized, "Сертификат агента не прочитан")
		}
		der = block.Bytes
	}
	if der == nil {
		return "", false, nil
	}
	certificate, err := x509.ParseCertificate(der)
	if err != nil {
		return "", true, Fail(http.StatusUnauthorized, "Сертификат агента не прочитан")
	}
	pool, err := AgentCAPool(c.Tx)
	if err != nil {
		return "", true, err
	}
	if _, err := certificate.Verify(x509.VerifyOptions{Roots: pool, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}); err != nil {
		return "", true, Fail(http.StatusUnauthorized, "Сертификат агента выдан не этой установкой или истёк")
	}
	return hex.EncodeToString(cryptomod.Sum(der)), true, nil
}

// plainLoopback applies only to installations that do not use the trusted gateway, such as start.ps1 without TLS.
func plainLoopback(c *Ctx) bool {
	if c.App.Cfg.TrustProxy || c.R.TLS != nil || c.R.Header.Get("X-Forwarded-For") != "" || c.R.Header.Get("X-SSL-Client-Verify") != "" {
		return false
	}
	host, _, err := net.SplitHostPort(c.R.RemoteAddr)
	if err != nil {
		return false
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// checkAgentCertificate applies the mode of mutual TLS to a request of an agent already known by its token.
func checkAgentCertificate(c *Ctx, endpoint *Endpoint) error {
	mode, err := AgentMTLSMode(c.Tx)
	if err != nil || mode == "off" {
		return err
	}
	fingerprint, presented, err := presentedCertificate(c)
	if err != nil {
		return err
	}
	if presented {
		if endpoint.CertSHA256 == "" || !strings.EqualFold(fingerprint, endpoint.CertSHA256) {
			return Fail(http.StatusUnauthorized, "Сертификат принадлежит другому агенту")
		}
		return nil
	}
	if mode == "required" && !plainLoopback(c) && !(c.R.Method == http.MethodPost && c.R.URL.Path == "/api/v1/agents/certificate" && endpoint.CertSHA256 == "") {
		return Fail(http.StatusUnauthorized, "Требуется сертификат агента (взаимная проверка TLS)")
	}
	return nil
}
