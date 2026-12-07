package jwks

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha1" // #nosec G505 -- Test the RFC 7517 x5t wire identifier.
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json/v2"
	"maps"
	"math/big"
	"testing"

	"github.com/zanelyn/zlynauth"
	"github.com/zanelyn/zlynauth/internal/josetest"
)

func TestJWKCertificateMetadata(t *testing.T) {
	t.Parallel()
	key := rsaKey(t)
	certificate := func(usage x509.KeyUsage) []byte {
		t.Helper()
		template := &x509.Certificate{SerialNumber: big.NewInt(1), KeyUsage: usage}
		der, err := x509.CreateCertificate(rand.Reader, template, template, key.Public(), key)
		if err != nil {
			t.Fatal(err)
		}
		return der
	}
	der := certificate(0)
	chainWithUsage := func(usage x509.KeyUsage) []string {
		return []string{base64.StdEncoding.EncodeToString(certificate(usage))}
	}
	enc := base64.RawURLEncoding.EncodeToString
	jwk := map[string]any{"kty": "RSA", "n": enc(key.N.Bytes()), "e": "AQAB", "kid": "leaf"}
	cert := base64.StdEncoding.EncodeToString(der)
	sha1Sum := sha1.Sum(der) // #nosec G401 -- Test the RFC 7517 x5t wire identifier.
	sha256Sum := sha256.Sum256(der)
	other := rsaKey(t)
	for _, tc := range []struct {
		name   string
		fields map[string]any
		want   bool
	}{
		{"matching", map[string]any{"x5c": []string{cert}, "x5t": enc(sha1Sum[:]), "x5t#S256": enc(sha256Sum[:])}, true},
		{"key-encipherment-only", map[string]any{"use": "sig", "x5c": chainWithUsage(x509.KeyUsageKeyEncipherment)}, false},
		{"digital-signature", map[string]any{"use": "sig", "x5c": chainWithUsage(x509.KeyUsageDigitalSignature)}, true},
		{"digital-signature-and-key-encipherment", map[string]any{"use": "sig", "x5c": chainWithUsage(x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment)}, true},
		{"standalone-thumbprints", map[string]any{"x5t": enc(sha1Sum[:]), "x5t#S256": enc(sha256Sum[:])}, true},
		{"different-public-key", map[string]any{"x5c": []string{cert}, "n": enc(other.N.Bytes())}, false},
		{"malformed-certificate", map[string]any{"x5c": []string{"YWJj"}}, false},
		{"malformed-later-certificate", map[string]any{"x5c": []string{cert, "YWJj"}}, false},
		{"bad-certificate-encoding", map[string]any{"x5c": []string{"%%%"}}, false},
		{"empty-chain", map[string]any{"x5c": []string{}}, false},
		{"null-chain", map[string]any{"x5c": nil}, false},
		{"malformed-url", map[string]any{"x5u": "https://example.org/%xx"}, false},
		{"relative-url", map[string]any{"x5u": "/certs/leaf.pem"}, false},
		{"standalone-url", map[string]any{"x5u": "https://example.org/unfetched"}, true},
		{"short-sha1", map[string]any{"x5t": enc(sha1Sum[:19])}, false},
		{"short-sha256", map[string]any{"x5t#S256": enc(sha256Sum[:31])}, false},
		{"different-sha1", map[string]any{"x5c": []string{cert}, "x5t": enc(make([]byte, sha1.Size))}, false},
		{"different-sha256", map[string]any{"x5c": []string{cert}, "x5t#S256": enc(make([]byte, sha256.Size))}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fields := maps.Clone(jwk)
			maps.Copy(fields, tc.fields)
			wire, err := json.Marshal(map[string]any{"keys": []any{fields}})
			if err != nil {
				t.Fatal(err)
			}
			set, err := decodeKeys(wire)
			if err != nil {
				t.Fatal(err)
			}
			if (len(set.keys) == 1) != tc.want {
				t.Errorf("got %d eligible keys", len(set.keys))
			}
		})
	}

	t.Run("alias-with-certificate", func(t *testing.T) {
		alias := maps.Clone(jwk)
		alias["kid"], alias["x5c"] = "alias", []string{cert}
		for _, alg := range []string{"RS256", "PS256"} {
			alias["alg"] = alg
			wire, err := json.Marshal(map[string]any{"keys": []any{jwk, alias}})
			if err != nil {
				t.Fatal(err)
			}
			set, err := decodeKeys(wire)
			if err != nil {
				t.Fatal(err)
			}
			if alg == "RS256" && (len(set.keys) != 2 || set.keys[0].material != set.keys[1].material) {
				t.Error("certificate changed the public key thumbprint")
			}
			if alg == "PS256" && len(set.keys) != 0 {
				t.Error("certificate alias retained a conflicting algorithm binding")
			}
		}
	})

	t.Run("encryption-certificate-with-signing-aliases", func(t *testing.T) {
		signing := maps.Clone(jwk)
		signing["use"], signing["alg"] = "sig", "RS256"
		certified := maps.Clone(signing)
		certified["kid"], certified["x5c"] = "certified", chainWithUsage(x509.KeyUsageDigitalSignature)
		encryption := maps.Clone(jwk)
		encryption["kid"], encryption["use"], encryption["alg"] = "encryption", "enc", "RSA-OAEP"
		encryption["x5c"] = chainWithUsage(x509.KeyUsageKeyEncipherment)
		independent := maps.Clone(signing)
		independent["kid"], independent["n"] = "independent", enc(other.N.Bytes())

		wire, err := json.Marshal(map[string]any{"keys": []any{signing, encryption, certified, independent}})
		if err != nil {
			t.Fatal(err)
		}
		set := serveKeys(string(wire))
		token := signed(t, zlynauth.RS256, other, "independent", "")
		if _, err := set.Verify(t.Context(), token, Algorithms(), IDToken); err != nil {
			t.Fatalf("independent signing key: %v", err)
		}
		eligible := set.current.Load().keys
		if len(eligible) != 1 || eligible[0].id != "independent" {
			t.Errorf("expected only the independent signing key, got %d eligible keys", len(eligible))
		}
	})
}

func TestCertificateChainOrderAndSignatures(t *testing.T) {
	t.Parallel()
	certificate := func(name string, key *ecdsa.PrivateKey, parent *x509.Certificate, signer *ecdsa.PrivateKey, ca bool) *x509.Certificate {
		t.Helper()
		template := &x509.Certificate{
			Subject: pkix.Name{CommonName: name}, SerialNumber: big.NewInt(1),
			BasicConstraintsValid: true, IsCA: ca, KeyUsage: x509.KeyUsageDigitalSignature,
		}
		if ca {
			template.KeyUsage |= x509.KeyUsageCertSign
		}
		if parent == nil {
			parent = template
		}
		der, err := x509.CreateCertificate(rand.Reader, template, parent, key.Public(), signer)
		if err != nil {
			t.Fatal(err)
		}
		cert, err := x509.ParseCertificate(der)
		if err != nil {
			t.Fatal(err)
		}
		return cert
	}
	rootKey, issuerKey, leafKey := ecKey(t, elliptic.P256()), ecKey(t, elliptic.P256()), ecKey(t, elliptic.P256())
	root := certificate("root", rootKey, nil, rootKey, true)
	issuer := certificate("issuer", issuerKey, root, rootKey, true)
	leaf := certificate("leaf", leafKey, issuer, issuerKey, false)
	wrongName := certificate("unrelated", issuerKey, root, rootKey, true)
	wrongKey := certificate("issuer", rootKey, root, rootKey, true)
	nonCA := certificate("issuer", issuerKey, root, rootKey, false)
	raw, err := json.Marshal(josetest.Key{Key: leafKey.Public(), KeyID: "leaf"})
	if err != nil {
		t.Fatal(err)
	}
	var jwk map[string]any
	if err := json.Unmarshal(raw, &jwk); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name  string
		chain []*x509.Certificate
		want  bool
	}{
		{"ordered", []*x509.Certificate{leaf, issuer, root}, true},
		{"partial", []*x509.Certificate{leaf, issuer}, true},
		{"wrong order", []*x509.Certificate{leaf, root, issuer}, false},
		{"wrong subject", []*x509.Certificate{leaf, wrongName}, false},
		{"wrong signer", []*x509.Certificate{leaf, wrongKey}, false},
		{"non-CA signer", []*x509.Certificate{leaf, nonCA}, false},
		{"unrelated last link", []*x509.Certificate{leaf, issuer, wrongName}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var chain []string
			for _, cert := range tc.chain {
				chain = append(chain, base64.StdEncoding.EncodeToString(cert.Raw))
			}
			jwk["x5c"] = chain
			doc, err := json.Marshal(map[string]any{"keys": []any{jwk}})
			if err != nil {
				t.Fatal(err)
			}
			set, err := decodeKeys(doc)
			if err != nil || (len(set.keys) == 1) != tc.want {
				t.Fatal("unexpected chain eligibility")
			}
		})
	}
}
