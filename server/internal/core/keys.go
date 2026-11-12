package core

import (
	"bytes"
	"regexp"
)

// EDSKeyClassifier is the classifier of private-key containers: the keys of an electronic digital signature (ЭЦП)
// and other private keys. Unlike the other classifiers it looks at the bytes of the file, not at its text, so a
// container renamed to ".txt" or ".jpg" is still a container.
const EDSKeyClassifier = "eds_key"

var pemPrivateKey = regexp.MustCompile(`-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED )?PRIVATE KEY-----`)

// derLength skips the length octets of a BER/DER element starting at data[at] and returns where its content
// begins. BouncyCastle (NCALayer, the keys of НУЦ РК) writes indefinite lengths (0x80), OpenSSL and Windows
// definite ones.
func derLength(data []byte, at int) (next int, ok bool) {
	if at >= len(data) {
		return 0, false
	}
	first := data[at]
	switch {
	case first < 0x80 || first == 0x80:
		return at + 1, true
	case first > 0x84:
		return 0, false
	}
	return at + 1 + int(first&0x7f), at+1+int(first&0x7f) <= len(data)
}

// isPKCS12 recognises a PFX: SEQUENCE { INTEGER 3, ContentInfo { OID pkcs7-data or pkcs7-signedData, … } }.
func isPKCS12(data []byte) bool {
	if len(data) < 24 || data[0] != 0x30 {
		return false
	}
	at, ok := derLength(data, 1)
	if !ok || !bytes.HasPrefix(data[at:], []byte{0x02, 0x01, 0x03}) {
		return false
	}
	at += 3
	if at >= len(data) || data[at] != 0x30 {
		return false
	}
	if at, ok = derLength(data, at+1); !ok {
		return false
	}
	pkcs7 := []byte{0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07}
	return bytes.HasPrefix(data[at:], pkcs7) && at+len(pkcs7) < len(data) && (data[at+len(pkcs7)] == 0x01 || data[at+len(pkcs7)] == 0x02)
}

// KeyContainers names the kinds of private-key containers the bytes of a file are: "pkcs12" (.p12, .pfx — the
// keys of НУЦ РК are such files), "jks" and "jceks" (Java key stores), "pem_private_key", "putty_private_key".
// Only the beginning of the file is looked at.
func KeyContainers(data []byte) []string {
	head := data
	if len(head) > 64*1024 {
		head = head[:64*1024]
	}
	kinds := []string{}
	if isPKCS12(head) {
		kinds = append(kinds, "pkcs12")
	}
	if bytes.HasPrefix(head, []byte{0xfe, 0xed, 0xfe, 0xed}) {
		kinds = append(kinds, "jks")
	}
	if bytes.HasPrefix(head, []byte{0xce, 0xce, 0xce, 0xce}) {
		kinds = append(kinds, "jceks")
	}
	if pemPrivateKey.Match(head) {
		kinds = append(kinds, "pem_private_key")
	}
	if bytes.HasPrefix(head, []byte("PuTTY-User-Key-File-")) {
		kinds = append(kinds, "putty_private_key")
	}
	return kinds
}
