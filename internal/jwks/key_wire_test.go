// The Ed25519 public JWK is from RFC 8037, Appendix A.2 (IETF).
// See THIRD_PARTY_NOTICES.md for attribution and license terms.

package jwks

import (
	"bytes"
	"crypto/elliptic"
	"encoding/base64"
	"encoding/json/v2"
	"maps"
	"testing"

	"github.com/zanelyn/zlynauth"
)

func TestJWKWireParameters(t *testing.T) {
	t.Parallel()
	enc := base64.RawURLEncoding.EncodeToString
	rsa := rsaKey(t)
	evenModulus := rsa.N.Bytes()
	evenModulus[len(evenModulus)-1] &^= 1
	shortModulus := rsa.N.Bytes()
	shortModulus[0] = shortModulus[0]&0x7f | 0x40 // Exactly 2047 bits, still odd.
	ecPoint, err := ecKey(t, elliptic.P256()).PublicKey.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	rsaJWK := map[string]string{"kty": "RSA", "n": enc(rsa.N.Bytes()), "e": "AQAB"}
	ecJWK := map[string]string{"kty": "EC", "crv": "P-256", "x": enc(ecPoint[1:33]), "y": enc(ecPoint[33:])}
	edJWK := map[string]string{"kty": "OKP", "crv": "Ed25519", "x": "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo"}
	for _, tc := range []struct {
		name         string
		base         map[string]string
		field, value string
	}{
		{"rsa-nonminimal-modulus", rsaJWK, "n", enc(append([]byte{0}, rsa.N.Bytes()...))},
		{"rsa-even-2048-bit-modulus", rsaJWK, "n", enc(evenModulus)},
		{"rsa-odd-2047-bit-modulus", rsaJWK, "n", enc(shortModulus)},
		{"rsa-empty-exponent", rsaJWK, "e", ""},
		{"rsa-exponent-one", rsaJWK, "e", "AQ"},
		{"rsa-padded-modulus", rsaJWK, "n", rsaJWK["n"] + "=="},
		{"rsa-newline-modulus", rsaJWK, "n", rsaJWK["n"] + "\n"},
		{"ec-short-x", ecJWK, "x", enc(ecPoint[2:33])},
		{"ec-long-y", ecJWK, "y", enc(ecPoint[32:])},
		{"ec-off-curve", ecJWK, "x", enc(bytes.Repeat([]byte{0xff}, 32))},
		{"ec-unsupported-curve", ecJWK, "crv", "P-224"},
		{"okp-short", edJWK, "x", enc(make([]byte, 31))},
		{"okp-long", edJWK, "x", enc(make([]byte, 33))},
		{"okp-tail-bits", edJWK, "x", "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURp"},
		{"okp-unsupported-curve", edJWK, "crv", "Ed448"},
		{"okp-ecdh", edJWK, "crv", "X25519"},
		{"okp-private", edJWK, "d", "AA"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fields := maps.Clone(tc.base)
			fields[tc.field] = tc.value
			raw, err := json.Marshal(fields)
			if err != nil {
				t.Fatal(err)
			}
			if _, ok := decodeKey(raw); ok {
				t.Error("malformed key was used for an algorithm binding")
			}
		})
	}
	t.Run("ed25519-aliases", func(t *testing.T) {
		alias := maps.Clone(edJWK)
		alias["kid"] = "alias"
		for _, alg := range []string{"Ed25519", "EdDSA", "ES256", "unknown"} {
			alias["alg"] = alg
			raw, err := json.Marshal(map[string]any{"keys": []any{edJWK, alias}})
			if err != nil {
				t.Fatal(err)
			}
			set, err := decodeKeys(raw)
			if err != nil {
				t.Fatal(err)
			}
			if alg == "Ed25519" && (len(set.keys) != 2 || set.keys[0].algorithm != zlynauth.Ed25519) {
				t.Error("expected default and explicit Ed25519 bindings")
			}
			if alg != "Ed25519" && len(set.keys) != 0 {
				t.Errorf("conflicting %q alias remained eligible", alg)
			}
		}
	})
}

func TestJWKSetRecordIsolation(t *testing.T) {
	t.Parallel()
	const record = `{"kty":"OKP","crv":"Ed25519","x":"11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo"`
	for _, invalid := range []string{
		`,"kid":"bad","k\u0069d":"again"}`, `,"kid":"\ud800"}`, ",\"kid\":\"\xff\"}",
		`,"key_ops":null}`, `,"key_ops":42}`, `,"key_ops":["verify","verify"]}`,
	} {
		raw := []byte(`{"keys":[` + record + `,"kid":"good"},` + record + invalid + `]}`)
		set, err := decodeKeys(raw)
		if err != nil || set.publishedKeys != 2 || len(set.keys) != 1 || set.keys[0].id != "good" {
			t.Fatal("a malformed record must be excluded and its sibling preserved")
		}
	}
	if _, err := decodeKeys([]byte(`{"keys":[],"k\u0065ys":[]}`)); err == nil {
		t.Error("accepted duplicate JWKS member")
	}
}
