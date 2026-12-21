package handler

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"time"
)

type oidcFlow struct {
	State    string `json:"s"`
	Provider string `json:"p"`
	Verifier string `json:"v"`
	Nonce    string `json:"n"`
	Expires  int64  `json:"e"`
}

var errInvalidOIDCFlow = errors.New("invalid or expired oidc flow")

var oidcFlowAAD = []byte("aegis/oidc-flow/v1")

func newOIDCGCM(key []byte) (cipher.AEAD, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

// sealOIDCFlow encrypts and authenticates the flow with AES-256-GCM. key must be 32 bytes.
func sealOIDCFlow(key []byte, f oidcFlow) (string, error) {
	gcm, err := newOIDCGCM(key)
	if err != nil {
		return "", err
	}
	plain, err := json.Marshal(f)
	if err != nil {
		return "", err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(gcm.Seal(nonce, nonce, plain, oidcFlowAAD)), nil
}

// openOIDCFlow reverses sealOIDCFlow.
func openOIDCFlow(key []byte, sealed string, now time.Time) (oidcFlow, error) {
	raw, err := base64.RawURLEncoding.DecodeString(sealed)
	if err != nil {
		return oidcFlow{}, errInvalidOIDCFlow
	}
	gcm, err := newOIDCGCM(key)
	if err != nil {
		return oidcFlow{}, err
	}
	if len(raw) < gcm.NonceSize() {
		return oidcFlow{}, errInvalidOIDCFlow
	}
	plain, err := gcm.Open(nil, raw[:gcm.NonceSize()], raw[gcm.NonceSize():], oidcFlowAAD)
	if err != nil {
		return oidcFlow{}, errInvalidOIDCFlow
	}
	var f oidcFlow
	if err := json.Unmarshal(plain, &f); err != nil {
		return oidcFlow{}, errInvalidOIDCFlow
	}
	if now.Unix() >= f.Expires {
		return oidcFlow{}, errInvalidOIDCFlow
	}
	return f, nil
}
