package oidc_test

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"testing/synctest"
	"time"

	"github.com/zanelyn/zlynauth"
	"github.com/zanelyn/zlynauth/internal/josetest"
	"github.com/zanelyn/zlynauth/internal/oidc"
)

// Run the issuer on the same clock as the client for exact deadline checks.
type profileTransport struct{ http.Handler }

func (s profileTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	w := httptest.NewRecorder()
	s.ServeHTTP(w, r)
	return w.Result(), nil
}

func TestSignedUserInfoTimes(t *testing.T) {
	const issuer = "https://issuer.example"
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	synctest.Test(t, func(t *testing.T) {
		time.Sleep(123456789 * time.Nanosecond)
		now := time.Now()
		at := func(offset time.Duration) string {
			v := now.Add(offset)
			return fmt.Sprintf("%d.%09d", v.Unix(), v.Nanosecond())
		}
		idToken := josetest.SignClaims(t, "ES256", key, nil, fixtureClaims(issuer, "valid"))
		var userInfo string
		mux := http.NewServeMux()
		mux.HandleFunc("GET /.well-known/openid-configuration", func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			if err := json.NewEncoder(w).Encode(map[string]any{
				"issuer": issuer, "authorization_endpoint": issuer + "/auth", "token_endpoint": issuer + "/token",
				"jwks_uri": issuer + "/keys", "userinfo_endpoint": issuer + "/user",
				"response_types_supported":              []string{"code"},
				"code_challenge_methods_supported":      []string{"S256"},
				"id_token_signing_alg_values_supported": []string{"ES256"}, "userinfo_signing_alg_values_supported": []string{"ES256"},
			}); err != nil {
				t.Error(err)
			}
		})
		mux.HandleFunc("GET /keys", func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			if err := json.NewEncoder(w).Encode(josetest.KeySet{Keys: []josetest.Key{{Key: key.Public()}}}); err != nil {
				t.Error(err)
			}
		})
		mux.HandleFunc("POST /token", func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			if err := json.NewEncoder(w).Encode(map[string]string{"id_token": idToken, "access_token": "access", "token_type": "Bearer"}); err != nil {
				t.Error(err)
			}
		})
		mux.HandleFunc("GET /user", func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "application/jwt")
			if _, err := io.WriteString(w, userInfo); err != nil {
				t.Error(err)
			}
		})
		p, err := oidc.New(t.Context(), oidc.Config{
			Issuer: issuer, ClientID: "web", ClientSecret: "secret", RedirectURI: callbackURI, Scopes: []string{"openid", "profile"},
			IDTokenSigningAlgorithm: zlynauth.ES256, UserInfoSigningAlgorithm: zlynauth.ES256, HTTPClient: &http.Client{Transport: profileTransport{mux}},
		})
		if err != nil {
			t.Fatal(err)
		}
		for _, tc := range []struct {
			name, exp, nbf string
			merge          bool
		}{
			{"both absent", "", "", true},
			{"both current", at(time.Minute), at(-time.Minute), true},
			{"before expiration", at(time.Nanosecond), "", true},
			{"at expiration", at(0), "", false},
			{"expired", at(-time.Nanosecond), at(-time.Minute), false},
			{"at early tolerance", "", at(time.Minute), true},
			{"beyond early tolerance", at(time.Hour), at(time.Minute + time.Nanosecond), false},
			{"exponent seconds", "253402300799999999999e-9", "-12345e-4", true},
			{"zero with large exponent", "", "0e2147483648", true},
			{"quoted expiration", `"253402300799"`, "", false},
			{"null expiration", "null", "", false},
			{"null not before", "", "null", false},
			{"non-number not before", "", "true", false},
			{"out of range", "1e40", "", false},
			{"excess precision", "", "1e-10", false},
		} {
			claims := map[string]any{"iss": issuer, "aud": "web", "sub": "stable-id", "name": "profile", "email": "person@example.org"}
			if tc.exp != "" {
				claims["exp"] = json.RawMessage(tc.exp)
			}
			if tc.nbf != "" {
				claims["nbf"] = json.RawMessage(tc.nbf)
			}
			userInfo = josetest.SignClaims(t, "ES256", key, nil, claims)
			wantName, wantEmail := "signed", ""
			if tc.merge {
				wantName, wantEmail = "profile", "person@example.org"
			}
			id, err := p.Exchange(t.Context(), "valid", "verifier", "nonce")
			if err != nil || id.Issuer != issuer || id.Subject != "stable-id" || id.Name != wantName || id.Email != wantEmail {
				t.Errorf("%s: identity = %+v, err = %v", tc.name, id.Identity, err)
			}
		}
	})
}
