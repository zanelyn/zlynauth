package resource_test

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"errors"
	"net/http"
	"sync/atomic"
	"testing"
	"time"

	"github.com/zanelyn/zlynauth"
	"github.com/zanelyn/zlynauth/internal/josetest"
	"github.com/zanelyn/zlynauth/resource"
)

type unexpectedTransport struct{ calls atomic.Int32 }

func (u *unexpectedTransport) RoundTrip(*http.Request) (*http.Response, error) {
	u.calls.Add(1)
	return nil, errors.New("unexpected outbound request")
}

func TestInvalidAlgorithmConfigurationMakesNoRequest(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		name string
		mode string
		list []zlynauth.SigningAlgorithm
	}{
		{"empty", resource.JWKS, []zlynauth.SigningAlgorithm{}},
		{"duplicate", resource.JWKS, []zlynauth.SigningAlgorithm{zlynauth.PS256, zlynauth.PS256}},
		{"unknown", resource.JWKS, []zlynauth.SigningAlgorithm{"ed25519"}},
		{"legacy EdDSA", resource.JWKS, []zlynauth.SigningAlgorithm{"EdDSA"}},
		{"unsigned", resource.JWKS, []zlynauth.SigningAlgorithm{"none"}},
		{"symmetric", resource.JWKS, []zlynauth.SigningAlgorithm{"HS256"}},
		{"introspection empty", resource.Introspection, []zlynauth.SigningAlgorithm{}},
		{"introspection populated", resource.Introspection, []zlynauth.SigningAlgorithm{zlynauth.RS256}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			transport := new(unexpectedTransport)
			cfg := resource.IssuerConfig{Issuer: "https://issuer.example", Mode: tt.mode,
				AccessTokenSigningAlgorithms: tt.list, HTTPClient: &http.Client{Transport: transport}}
			if _, err := resource.Discover(t.Context(), cfg); err == nil || transport.calls.Load() != 0 {
				t.Fatalf("Discover returned %v and made %d requests", err, transport.calls.Load())
			}
		})
	}
}

func TestAccessTokenSigningAlgorithms(t *testing.T) {
	t.Parallel()
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	for _, alg := range []zlynauth.SigningAlgorithm{
		zlynauth.ES256, zlynauth.ES384, zlynauth.ES512, zlynauth.RS256, zlynauth.RS384,
		zlynauth.RS512, zlynauth.PS256, zlynauth.PS384, zlynauth.PS512, zlynauth.Ed25519,
	} {
		t.Run(string(alg), func(t *testing.T) {
			mux, cfg := resourceIssuer(t)
			var key crypto.Signer = rsaKey
			curve := map[zlynauth.SigningAlgorithm]elliptic.Curve{
				zlynauth.ES256: elliptic.P256(), zlynauth.ES384: elliptic.P384(), zlynauth.ES512: elliptic.P521(),
			}[alg]
			if curve != nil {
				ec, err := ecdsa.GenerateKey(curve, rand.Reader)
				if err != nil {
					t.Fatal(err)
				}
				key = ec
			}
			if alg == zlynauth.Ed25519 {
				_, edKey, err := ed25519.GenerateKey(rand.Reader)
				if err != nil {
					t.Fatal(err)
				}
				key = edKey
			}
			material := josetest.Key{Key: key.Public(), Algorithm: string(alg), Use: "sig"}
			mux.HandleFunc("GET /keys", func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				if err := json.NewEncoder(w).Encode(josetest.KeySet{Keys: []josetest.Key{material}}); err != nil {
					t.Error(err)
				}
			})
			now := time.Now()
			claims := fixtureAccessClaims{Issuer: cfg.Issuer, Subject: "reader", ID: "book-token", Audience: "catalog",
				IssuedAt: now.Unix(), Expiry: now.Add(time.Hour).Unix(), ClientID: "reader-client"}
			header := map[string]any{"typ": "at+jwt"}
			token := josetest.SignClaims(t, string(alg), key, header, claims)
			var legacy string
			if alg == zlynauth.Ed25519 {
				legacy = josetest.SignClaims(t, "EdDSA", key, header, claims)
			}
			other := zlynauth.ES256
			if alg == other {
				other = zlynauth.RS256
			}
			for _, list := range [][]zlynauth.SigningAlgorithm{nil, {alg}, {other}} {
				cfg.AccessTokenSigningAlgorithms = list
				v, err := makeVerifier(t, cfg, resource.Config{Audience: "catalog"}, resource.JWKS)
				if err != nil {
					t.Fatal(err)
				}
				excluded := len(list) != 0 && list[0] == other
				if len(list) != 0 {
					list[0] = other // An existing verifier owns its policy.
				}
				grant, err := v.VerifyAccessToken(t.Context(), token)
				if excluded {
					if !errors.Is(err, resource.ErrInvalidToken) {
						t.Fatalf("excluded algorithm: %v", err)
					}
				} else if err != nil || grant.Subject != "reader" {
					t.Fatalf("verify: %v", err)
				}
				if alg == zlynauth.Ed25519 && !excluded {
					if _, err := v.VerifyAccessToken(t.Context(), legacy); !errors.Is(err, resource.ErrInvalidToken) {
						t.Errorf("legacy EdDSA token: %v", err)
					}
				}
			}
		})
	}
}
