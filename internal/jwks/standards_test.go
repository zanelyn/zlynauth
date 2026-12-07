// Published vectors are from RFCs 7515, 7638, 8032 and 8037, and
// draft-ietf-jose-cfrg-curves-00. The project generated the PS384 vector
// with Node.js. See THIRD_PARTY_NOTICES.md for attribution and license terms.

package jwks

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/hex"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
	"os"
	"strings"
	"testing"

	"github.com/zanelyn/zlynauth"
)

func TestSignatureAndThumbprintVectors(t *testing.T) {
	var vectors struct {
		Signatures []struct {
			Source    string                    `json:"source"`
			Algorithm zlynauth.SigningAlgorithm `json:"algorithm"`
			Key       jsontext.Value            `json:"key"`
			Token     string                    `json:"token"`
		} `json:"signatures"`
		Thumbprints []struct {
			Source string         `json:"source"`
			Key    jsontext.Value `json:"key"`
			SHA256 string         `json:"sha256"`
		} `json:"thumbprints"`
	}
	raw, err := os.ReadFile("testdata/standards.json")
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(raw, &vectors, json.RejectUnknownMembers(true)); err != nil {
		t.Fatal(err)
	}
	if len(vectors.Signatures) != 6 || len(vectors.Thumbprints) != 2 {
		t.Fatal("incomplete signature or thumbprint fixtures")
	}
	for _, v := range vectors.Signatures {
		t.Run(v.Source, func(t *testing.T) {
			set := serveKeys(`{"keys":[` + string(v.Key) + "]}")
			got, err := set.Verify(t.Context(), v.Token, []zlynauth.SigningAlgorithm{v.Algorithm}, IDToken)
			if v.Algorithm == "EdDSA" {
				if !errors.Is(err, ErrInvalid) {
					t.Fatalf("deprecated signing algorithm returned %v", err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			parts := strings.Split(v.Token, ".")
			if base64.RawURLEncoding.EncodeToString(got) != parts[1] {
				t.Fatal("verified payload differs from fixture octets")
			}
			signature, err := base64.RawURLEncoding.DecodeString(parts[2])
			if err != nil {
				t.Fatal(err)
			}
			signature[0] ^= 1
			parts[2] = base64.RawURLEncoding.EncodeToString(signature)
			if _, err := set.Verify(t.Context(), strings.Join(parts, "."), Algorithms(), IDToken); !errors.Is(err, ErrInvalid) {
				t.Fatalf("altered signature returned %v", err)
			}
		})
	}
	for _, v := range vectors.Thumbprints {
		t.Run(v.Source, func(t *testing.T) {
			key, ok := decodeKey(v.Key)
			if !ok || base64.RawURLEncoding.EncodeToString([]byte(key.material)) != v.SHA256 {
				t.Fatal("public JWK thumbprint differs from published SHA-256")
			}
		})
	}
}

func TestEd25519RFC8032(t *testing.T) {
	t.Parallel()
	raw, err := os.ReadFile("testdata/rfc8032.json")
	if err != nil {
		t.Fatal(err)
	}
	var vectors []struct {
		Name      string `json:"name"`
		PublicKey string `json:"publicKey"`
		Message   string `json:"message"`
		Signature string `json:"signature"`
	}
	if err := json.Unmarshal(raw, &vectors, json.RejectUnknownMembers(true)); err != nil {
		t.Fatal(err)
	}
	messageSizes := [...]int{0, 1, 2, 1023, 64}
	if len(vectors) != len(messageSizes) {
		t.Fatal("incomplete RFC 8032 section 7.1 fixtures")
	}
	algorithm, ok := lookupAlgorithm(zlynauth.Ed25519)
	if !ok {
		t.Fatal("missing Ed25519 algorithm")
	}
	for i, v := range vectors {
		t.Run(v.Name, func(t *testing.T) {
			pub, err := hex.DecodeString(v.PublicKey)
			if err != nil {
				t.Fatal(err)
			}
			message, err := hex.DecodeString(v.Message)
			if err != nil || len(message) != messageSizes[i] {
				t.Fatalf("message length = %d, decode error = %v", len(message), err)
			}
			signature, err := hex.DecodeString(v.Signature)
			if err != nil {
				t.Fatal(err)
			}
			x := base64.RawURLEncoding.EncodeToString(pub)
			k, ok := decodeKey([]byte(`{"kty":"OKP","crv":"Ed25519","x":"` + x + `"}`))
			key, isEd := k.verifier.(ed25519.PublicKey)
			if !ok || !isEd || !bytes.Equal(key, pub) || k.algorithm != algorithm.name {
				t.Fatal("RFC 8032 public key import mismatch")
			}
			s := compactSignature{algorithm: algorithm, input: string(message), signature: signature}
			if !s.verifies(k.verifier) {
				t.Fatal("RFC 8032 signature rejected")
			}
			signature[0] ^= 1
			if s.verifies(k.verifier) {
				t.Fatal("altered signature accepted")
			}
		})
	}
}
