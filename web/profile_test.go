package web_test

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"reflect"
	"testing"
	"time"

	"github.com/zanelyn/zlynauth"
	"github.com/zanelyn/zlynauth/web"
)

func TestCallbackOptionalProfileClaims(t *testing.T) {
	t.Parallel()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	const signedEmail = "signed@example.org"
	const signed = `"preferred_username":"signed","email":"signed@example.org","email_verified":true`
	for _, tc := range []struct {
		name, idClaims, userInfo string
		username, email          string
		verified                 *bool
	}{
		{"ID token", signed, `{"sub":"person"}`, "signed", signedEmail, new(true)},
		{"explicit false", signed, `{"sub":"person","email":"signed@example.org","email_verified":false}`, "signed", signedEmail, new(false)},
		{"missing state", `"preferred_username":"signed"`, `{"sub":"person","email":"new@example.org"}`, "signed", "new@example.org", nil},
		{"changed address", signed, `{"sub":"person","email":"new@example.org"}`, "signed", "new@example.org", nil},
		{"standalone state", signed, `{"sub":"person","email_verified":false}`, "signed", signedEmail, new(true)},
		{"standalone true", `"email":"signed@example.org"`, `{"sub":"person","email_verified":true}`, "", signedEmail, nil},
		{"malformed state", signed, `{"sub":"person","preferred_username":"info","email":"new@example.org","email_verified":"true"}`, "info", "new@example.org", nil},
		{"malformed address", signed, `{"sub":"person","preferred_username":"info","email":[],"email_verified":false}`, "info", signedEmail, new(true)},
		{"malformed signed fields", `"preferred_username":[],"email":"signed@example.org","email_verified":42`, `{"sub":"person","preferred_username":"info"}`, "info", signedEmail, nil},
		{"mismatched subject", signed, `{"sub":"other","preferred_username":"other","email":"other@example.org","email_verified":false}`, "signed", signedEmail, new(true)},
		{"missing subject", signed, `{"preferred_username":"other","email":"other@example.org","email_verified":true}`, "signed", signedEmail, new(true)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			mux := http.NewServeMux()
			server := httptest.NewTLSServer(mux)
			t.Cleanup(server.Close)
			const kid = "fixture"
			mux.Handle("GET /keys", fixtureKeys(t, key, kid, zlynauth.RS256))
			mux.HandleFunc("GET /.well-known/openid-configuration", func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				if err := json.NewEncoder(w).Encode(map[string]any{
					"issuer": server.URL, "authorization_endpoint": server.URL + "/authorize", "token_endpoint": server.URL + "/token",
					"jwks_uri": server.URL + "/keys", "userinfo_endpoint": server.URL + "/userinfo",
					"response_types_supported":              []string{"code"},
					"code_challenge_methods_supported":      []string{"S256"},
					"id_token_signing_alg_values_supported": []string{"RS256"},
				}); err != nil {
					t.Error(err)
				}
			})
			client, err := web.New(t.Context(), web.Config{
				Issuer: server.URL, ClientID: "web", ClientSecret: zlynauth.NewSecret("fixture"), RedirectURI: callbackURL,
				Scopes: []string{"openid", "profile", "email"}, HTTPClient: server.Client(),
			})
			if err != nil {
				t.Fatal(err)
			}
			begin := httptest.NewRecorder()
			if err := deliverLogin(client, begin, httptest.NewRequestWithContext(t.Context(), http.MethodGet, "https://app.example/login", nil), web.LoginOptions{}); err != nil {
				t.Fatal(err)
			}
			location, err := url.Parse(begin.Header().Get("Location"))
			if err != nil {
				t.Fatal(err)
			}
			auth := location.Query()
			now := time.Now()
			claims := fmt.Sprintf(`{"iss":%q,"sub":"person","aud":"web","nonce":%q,"iat":%d,"exp":%d,%s}`,
				server.URL, auth.Get("nonce"), now.Unix(), now.Add(time.Hour).Unix(), tc.idClaims)
			idToken := signFixture(t, key, kid, zlynauth.RS256, claims)
			mux.HandleFunc("POST /token", func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				if err := json.NewEncoder(w).Encode(map[string]string{"id_token": idToken, "access_token": "access", "token_type": "Bearer"}); err != nil {
					t.Error(err)
				}
			})
			mux.HandleFunc("GET /userinfo", func(w http.ResponseWriter, r *http.Request) {
				if r.Header.Get("Authorization") != "Bearer access" {
					t.Error("missing UserInfo access token")
				}
				w.Header().Set("Content-Type", "application/json")
				if _, err := io.WriteString(w, tc.userInfo); err != nil {
					t.Error(err)
				}
			})
			q := url.Values{"state": {auth.Get("state")}, "code": {"ok"}}
			callback := httptest.NewRequestWithContext(t.Context(), http.MethodGet, callbackURL+"?"+q.Encode(), nil)
			callback.AddCookie((&http.Response{Header: begin.Header()}).Cookies()[0])
			got, err := client.Callback(httptest.NewRecorder(), callback)
			want := web.Identity{Issuer: server.URL, Subject: "person", PreferredUsername: tc.username, Email: tc.email, EmailVerified: tc.verified}
			if err != nil || !reflect.DeepEqual(got.Identity, want) {
				t.Fatalf("identity %+v, error %v; want %+v", got.Identity, err, want)
			}
			if !got.IDTokenHint.IsZero() {
				t.Fatal("returned an ID token without a provider logout endpoint")
			}
		})
	}
}

func TestCallbackProfileClaimUnicode(t *testing.T) {
	t.Parallel()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, value string
		valid       bool
	}{
		{"invalid UTF-8", "\"\xff\"", false},
		{"unpaired high surrogate", `"\ud800"`, false},
		{"unpaired low surrogate", `"\udc00"`, false},
		{"nested duplicate in optional claim", `{"x":1,"\u0078":2}`, false},
		{"literal replacement character", "\"\ufffd\"", true},
		{"escaped replacement character", `"\ufffd"`, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Run("ID token", func(t *testing.T) {
				s := callbackIssuer{t: t, key: key, alg: zlynauth.ES256, extraIDMembers: `,"preferred_username":` + tc.value}
				got, err := s.signIn()
				if tc.valid {
					if err != nil || got.Identity.PreferredUsername != "\ufffd" {
						t.Errorf("valid ID token returned username %q and error %v", got.Identity.PreferredUsername, err)
					}
				} else if !errors.Is(err, web.ErrInvalidCallback) || !reflect.ValueOf(got).IsZero() || s.profileCalls != 0 {
					t.Errorf("invalid ID token returned identity %+v, error %v and %d UserInfo calls", got.Identity, err, s.profileCalls)
				}
			})
			for _, mode := range []struct {
				name     string
				unsigned bool
			}{{"JSON UserInfo", true}, {"signed UserInfo", false}} {
				t.Run(mode.name, func(t *testing.T) {
					s := callbackIssuer{
						t: t, key: key, alg: zlynauth.ES256, unsignedInfo: mode.unsigned,
						profileClaims: map[string]any{"preferred_username": json.RawMessage(tc.value)},
					}
					got, err := s.signIn()
					wantName, wantUsername := "ID token", ""
					if tc.valid {
						wantName, wantUsername = "UserInfo", "\ufffd"
					}
					if err != nil || got.Identity.Name != wantName || got.Identity.PreferredUsername != wantUsername || s.profileCalls != 1 {
						t.Errorf("callback returned name %q, username %q, error %v and %d UserInfo calls", got.Identity.Name, got.Identity.PreferredUsername, err, s.profileCalls)
					}
				})
			}
		})
	}
}
