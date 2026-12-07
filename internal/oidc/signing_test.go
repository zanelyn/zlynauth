package oidc_test

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/zanelyn/zlynauth"
	"github.com/zanelyn/zlynauth/internal/josetest"
	"github.com/zanelyn/zlynauth/internal/oidc"
)

func TestExchangeWithRegisteredAlgorithms(t *testing.T) {
	t.Parallel()
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	infoKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		alg    zlynauth.SigningAlgorithm
		digest crypto.Hash
		curve  elliptic.Curve
	}{
		{zlynauth.RS256, crypto.SHA256, nil}, {zlynauth.RS384, crypto.SHA384, nil}, {zlynauth.RS512, crypto.SHA512, nil},
		{zlynauth.ES256, crypto.SHA256, elliptic.P256()}, {zlynauth.ES384, crypto.SHA384, elliptic.P384()}, {zlynauth.ES512, crypto.SHA512, elliptic.P521()},
		{zlynauth.PS256, crypto.SHA256, nil}, {zlynauth.PS384, crypto.SHA384, nil}, {zlynauth.PS512, crypto.SHA512, nil},
	} {
		t.Run(string(tc.alg), func(t *testing.T) {
			var key crypto.Signer = rsaKey
			if tc.curve != nil {
				ecKey, err := ecdsa.GenerateKey(tc.curve, rand.Reader)
				if err != nil {
					t.Fatal(err)
				}
				key = ecKey
			}
			mux := http.NewServeMux()
			server := httptest.NewTLSServer(mux)
			t.Cleanup(server.Close)
			mux.HandleFunc("GET /.well-known/openid-configuration", func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				if err := json.NewEncoder(w).Encode(map[string]any{
					"issuer": server.URL, "authorization_endpoint": server.URL + "/auth", "token_endpoint": server.URL + "/token",
					"jwks_uri": server.URL + "/keys", "userinfo_endpoint": server.URL + "/user",
					"response_types_supported":              []string{"code"},
					"code_challenge_methods_supported":      []string{"S256"},
					"id_token_signing_alg_values_supported": []string{string(tc.alg)}, "userinfo_signing_alg_values_supported": []string{"ES256"},
				}); err != nil {
					t.Error(err)
				}
			})
			mux.HandleFunc("GET /keys", func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				if err := json.NewEncoder(w).Encode(josetest.KeySet{Keys: []josetest.Key{
					{Key: key.Public(), KeyID: "id", Algorithm: string(tc.alg), Use: "sig"},
					{Key: infoKey.Public(), KeyID: "info", Algorithm: "ES256", Use: "sig"},
				}}); err != nil {
					t.Error(err)
				}
			})
			mux.HandleFunc("POST /token", func(w http.ResponseWriter, r *http.Request) {
				code := r.PostFormValue("code")
				header := map[string]any{"kid": "id"}
				if code == "access-type" {
					header["typ"] = "at+jwt"
				}
				hash := tc.digest.New()
				hash.Write([]byte(code))
				sum := hash.Sum(nil)
				var atHash any = base64.RawURLEncoding.EncodeToString(sum[:len(sum)/2])
				switch code {
				case "wrong-hash":
					atHash = base64.RawURLEncoding.EncodeToString(sum)
				case "empty-hash":
					atHash = ""
				case "null-hash":
					atHash = nil
				}
				base := fixtureClaims(server.URL, code)
				claims := struct {
					signInClaims
					AtHash any `json:"at_hash"`
					Issued any `json:"iat,omitempty"`
				}{base, atHash, base.Issued}
				if code == "quoted-iat" {
					claims.Issued = "1"
				}
				raw, err := josetest.EncodeClaims(string(tc.alg), key, header, claims)
				if err != nil {
					t.Error(err)
					return
				}
				w.Header().Set("Content-Type", "application/json")
				if err := json.NewEncoder(w).Encode(map[string]string{"id_token": raw, "access_token": code, "token_type": "Bearer"}); err != nil {
					t.Error(err)
				}
			})
			mux.HandleFunc("GET /user", func(w http.ResponseWriter, r *http.Request) {
				if r.Header.Get("Accept") != "application/jwt" {
					t.Error("incorrect signed UserInfo Accept")
				}
				header := map[string]any{"kid": "info"}
				if r.Header.Get("Authorization") == "Bearer access-type-info" {
					header["typ"] = "application/at+jwt"
				}
				raw, err := josetest.EncodeClaims("ES256", infoKey, header, map[string]any{"iss": server.URL, "aud": "web", "sub": "stable-id", "name": "registered UserInfo"})
				if err != nil {
					t.Error(err)
					return
				}
				w.Header().Set("Content-Type", "application/jwt; charset=UTF-8")
				if _, err := io.WriteString(w, raw); err != nil {
					t.Error(err)
				}
			})
			p, err := oidc.New(t.Context(), oidc.Config{Issuer: server.URL, ClientID: "web", ClientSecret: "secret",
				RedirectURI: callbackURI, Scopes: []string{"openid", "profile"}, HTTPClient: server.Client(),
				IDTokenSigningAlgorithm: tc.alg, UserInfoSigningAlgorithm: zlynauth.ES256,
			})
			if err != nil {
				t.Fatal(err)
			}
			if id, err := p.Exchange(t.Context(), "valid", "verifier", "nonce"); err != nil || id.Name != "registered UserInfo" {
				t.Fatalf("valid exchange = %v, %q", err, id.Name)
			}
			if id, err := p.Exchange(t.Context(), "access-type-info", "verifier", "nonce"); err != nil || id.Name != "signed" {
				t.Fatalf("access token as UserInfo = %v, %q", err, id.Name)
			}
			for _, bad := range []string{"wrong-hash", "empty-hash", "null-hash", "access-type", "quoted-iat"} {
				if _, err := p.Exchange(t.Context(), bad, "verifier", "nonce"); !errors.Is(err, oidc.ErrInvalidResponse) {
					t.Errorf("%s accepted or misclassified: %v", bad, err)
				}
			}
		})
	}
}
