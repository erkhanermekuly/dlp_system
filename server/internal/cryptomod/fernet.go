package cryptomod

import (
	"bytes"
	"crypto/cipher"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"strings"
	"time"
)

// Fernet tokens are the encrypted form release 0.5.0 wrote to the database and to disk (MFA secrets, evidence,
// sealed keys): version 0x80, time, IV, AES-128-CBC ciphertext, HMAC-SHA256 over everything before it. The cipher
// and the MAC come from the provider in force.

var errFernet = errors.New("зашифрованное значение повреждено или ключ не подходит")

const blockSize = 16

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

// FernetEncrypt returns a token for data under a Fernet key (32 bytes in base64url).
func FernetEncrypt(key, data []byte) ([]byte, error) {
	signing, encryption, err := fernetKeys(key)
	if err != nil {
		return nil, err
	}
	block, err := Current().BlockCipher(encryption)
	if err != nil {
		return nil, err
	}
	padding := blockSize - len(data)%blockSize
	padded := append(append([]byte{}, data...), bytes.Repeat([]byte{byte(padding)}, padding)...)
	token := make([]byte, 25, 25+len(padded)+32)
	token[0] = 0x80
	binary.BigEndian.PutUint64(token[1:9], uint64(time.Now().Unix()))
	Read(token[9:25])
	encrypted := make([]byte, len(padded))
	cipher.NewCBCEncrypter(block, token[9:25]).CryptBlocks(encrypted, padded)
	token = append(token, encrypted...)
	mac := NewMAC(signing)
	mac.Write(token)
	token = mac.Sum(token)
	out := make([]byte, base64.URLEncoding.EncodedLen(len(token)))
	base64.URLEncoding.Encode(out, token)
	return out, nil
}

// FernetDecrypt opens a token.
func FernetDecrypt(key, token []byte) ([]byte, error) {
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
	if len(raw) < 25+blockSize+32 || raw[0] != 0x80 || (len(raw)-25-32)%blockSize != 0 {
		return nil, errFernet
	}
	body, sum := raw[:len(raw)-32], raw[len(raw)-32:]
	mac := NewMAC(signing)
	mac.Write(body)
	if !Equal(mac.Sum(nil), sum) {
		return nil, errFernet
	}
	block, err := Current().BlockCipher(encryption)
	if err != nil {
		return nil, err
	}
	plain := make([]byte, len(body)-25)
	cipher.NewCBCDecrypter(block, body[9:25]).CryptBlocks(plain, body[25:])
	padding := int(plain[len(plain)-1])
	if padding == 0 || padding > blockSize || padding > len(plain) {
		return nil, errFernet
	}
	return plain[:len(plain)-padding], nil
}
