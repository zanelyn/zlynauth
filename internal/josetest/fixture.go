// Package josetest creates signed compact tokens and public key documents for tests.
package josetest

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"maps"
	"math/big"
	"strings"
	"testing"
)

var base64URL = base64.RawURLEncoding

// Key represents public key material and optional JWK metadata.
type Key struct {
	Key       crypto.PublicKey
	KeyID     string
	Algorithm string
	Use       string
}

// MarshalJSON encodes a public RSA, ECDSA, or Ed25519 fixture key.
func (k Key) MarshalJSON() ([]byte, error) {
	fields := make(map[string]string)
	switch key := k.Key.(type) {
	case *rsa.PublicKey:
		fields["kty"] = "RSA"
		fields["n"] = base64URL.EncodeToString(key.N.Bytes())
		fields["e"] = base64URL.EncodeToString(big.NewInt(int64(key.E)).Bytes())
	case *ecdsa.PublicKey:
		point, err := key.Bytes()
		if err != nil {
			return nil, err
		}
		width := (len(point) - 1) / 2
		fields["kty"] = "EC"
		fields["crv"] = key.Params().Name
		fields["x"] = base64URL.EncodeToString(point[1 : 1+width])
		fields["y"] = base64URL.EncodeToString(point[1+width:])
	case ed25519.PublicKey:
		fields["kty"] = "OKP"
		fields["crv"] = "Ed25519"
		fields["x"] = base64URL.EncodeToString(key)
	default:
		return nil, fmt.Errorf("unsupported fixture key %T", k.Key)
	}
	if k.KeyID != "" {
		fields["kid"] = k.KeyID
	}
	if k.Algorithm != "" {
		fields["alg"] = k.Algorithm
	}
	if k.Use != "" {
		fields["use"] = k.Use
	}
	return json.Marshal(fields)
}

// KeySet contains the public keys published by a test issuer.
type KeySet struct {
	Keys []Key `json:"keys"`
}

// Sign signs the given bytes verbatim and fails the test if fixture construction fails.
func Sign(t testing.TB, alg string, key crypto.Signer, header map[string]any, payload []byte) string {
	t.Helper()
	token, err := encode(alg, key, header, payload)
	if err != nil {
		t.Fatal(err)
	}
	return token
}

// SignClaims marshals and signs claims for a test.
func SignClaims(t testing.TB, alg string, key crypto.Signer, header map[string]any, claims any) string {
	t.Helper()
	token, err := EncodeClaims(alg, key, header, claims)
	if err != nil {
		t.Fatal(err)
	}
	return token
}

// EncodeClaims returns fixture construction errors to callers such as test HTTP handlers.
func EncodeClaims(alg string, key crypto.Signer, header map[string]any, claims any) (string, error) {
	payload, err := json.Marshal(claims)
	if err != nil {
		return "", err
	}
	return encode(alg, key, header, payload)
}

func encode(alg string, key crypto.Signer, header map[string]any, payload []byte) (string, error) {
	protected := make(map[string]any, len(header)+1)
	maps.Copy(protected, header)
	protected["alg"] = alg
	raw, err := json.Marshal(protected)
	if err != nil {
		return "", err
	}
	input := base64URL.EncodeToString(raw) + "." + base64URL.EncodeToString(payload)
	signature, err := sign(alg, key, []byte(input))
	if err != nil {
		return "", err
	}
	return input + "." + base64URL.EncodeToString(signature), nil
}

func sign(alg string, key crypto.Signer, input []byte) ([]byte, error) {
	var hash crypto.Hash
	var digest []byte
	switch alg {
	case "Ed25519", "EdDSA":
		return key.Sign(rand.Reader, input, crypto.Hash(0))
	case "RS256", "PS256", "ES256":
		sum := sha256.Sum256(input)
		hash, digest = crypto.SHA256, sum[:]
	case "RS384", "PS384", "ES384":
		sum := sha512.Sum384(input)
		hash, digest = crypto.SHA384, sum[:]
	case "RS512", "PS512", "ES512":
		sum := sha512.Sum512(input)
		hash, digest = crypto.SHA512, sum[:]
	default:
		return nil, fmt.Errorf("unsupported fixture algorithm %q", alg)
	}
	if strings.HasPrefix(alg, "PS") {
		return key.Sign(rand.Reader, digest, &rsa.PSSOptions{Hash: hash, SaltLength: rsa.PSSSaltLengthEqualsHash})
	}
	if strings.HasPrefix(alg, "ES") {
		ec, ok := key.(*ecdsa.PrivateKey)
		if !ok {
			return nil, fmt.Errorf("ECDSA fixture requires an ECDSA key, got %T", key)
		}
		r, s, err := ecdsa.Sign(rand.Reader, ec, digest)
		if err != nil {
			return nil, err
		}
		width := (ec.Params().BitSize + 7) / 8
		signature := make([]byte, 2*width)
		r.FillBytes(signature[:width])
		s.FillBytes(signature[width:])
		return signature, nil
	}
	return key.Sign(rand.Reader, digest, hash)
}
