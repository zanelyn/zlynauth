package main

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/zanelyn/zlynauth/resource"
)

// signedAccessToken issues a fixture token with the advertised key.
func signedAccessToken(t *testing.T, key *rsa.PrivateKey, issuer, audience, scope string) string {
	t.Helper()
	b64 := base64.RawURLEncoding.EncodeToString
	now := time.Now()
	claims, err := json.Marshal(map[string]any{
		"iss": issuer, "sub": "reader", "client_id": "reader-client", "aud": audience,
		"exp": now.Add(time.Minute).Unix(), "iat": now.Unix(), "jti": "fixture", "scope": scope,
	})
	if err != nil {
		t.Fatal(err)
	}
	input := b64([]byte(`{"alg":"RS256","typ":"at+jwt"}`)) + "." + b64(claims)
	hash := sha256.Sum256([]byte(input))
	signature, err := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, hash[:])
	if err != nil {
		t.Fatal(err)
	}
	return input + "." + b64(signature)
}

func TestJWKSProtectedCatalog(t *testing.T) {
	t.Parallel()
	const catalog = "https://api.example/catalog"
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	server := httptest.NewTLSServer(mux)
	t.Cleanup(server.Close)
	mux.HandleFunc("GET /.well-known/oauth-authorization-server", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if err := json.NewEncoder(w).Encode(map[string]string{"issuer": server.URL, "jwks_uri": server.URL + "/keys"}); err != nil {
			t.Error(err)
		}
	})
	mux.HandleFunc("GET /keys", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/jwk-set+json")
		b64 := base64.RawURLEncoding.EncodeToString
		keys := []map[string]string{{"kty": "RSA", "alg": "RS256", "use": "sig", "n": b64(key.N.Bytes()), "e": b64(big.NewInt(int64(key.E)).Bytes())}}
		if err := json.NewEncoder(w).Encode(map[string]any{"keys": keys}); err != nil {
			t.Error(err)
		}
	})
	issuer, err := resource.Discover(t.Context(), resource.IssuerConfig{Issuer: server.URL, Mode: resource.JWKS, HTTPClient: server.Client()})
	if err != nil {
		t.Fatal(err)
	}
	verifier, err := issuer.Verifier(resource.Config{Audience: catalog})
	if err != nil {
		t.Fatal(err)
	}
	meta, err := resource.NewMetadata(catalog, server.URL, catalogScope)
	if err != nil {
		t.Fatal(err)
	}
	handler, err := catalogRoutes(verifier, meta)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		audience, scope string
		status          int
		code            string
	}{
		{catalog, catalogScope, 200, ""},
		{catalog + "/other", catalogScope, 401, "invalid_token"},
		{catalog, "catalog:list", 403, "insufficient_scope"},
	} {
		req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/catalog", nil)
		req.Header.Set("Authorization", "Bearer "+signedAccessToken(t, key, server.URL, tc.audience, tc.scope))
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, req)
		if w.Code != tc.status {
			t.Fatalf("audience %q and scope %q returned %d, want %d", tc.audience, tc.scope, w.Code, tc.status)
		}
		if tc.code == "" {
			if w.Body.String() != "{\"count\":4}\n" {
				t.Errorf("unexpected catalog: %s", w.Body)
			}
		} else if !strings.Contains(w.Header().Get("WWW-Authenticate"), `error="`+tc.code+`"`) {
			t.Errorf("missing %s challenge", tc.code)
		}
	}
}
