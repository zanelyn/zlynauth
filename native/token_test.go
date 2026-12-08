package native

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/zanelyn/zlynauth"
)

func TestGrantResponseBearerTokenSyntax(t *testing.T) {
	for _, tc := range []struct {
		name  string
		token string
		valid bool
	}{
		{"one character", "A", true},
		{"all character classes and trailing equals", "Az0-._~+/===", true},
		{"JWT", "a.b.c", true},
		{"empty", "", false},
		{"only equals", "==", false},
		{"leading equals", "=private-access", false},
		{"interior equals", "private-access=value", false},
		{"leading space", " private-access", false},
		{"trailing space", "private-access ", false},
		{"embedded space", "private-access token", false},
		{"tab", "private-access\t", false},
		{"line break", "private-access\r\n", false},
		{"NUL", "private-access\x00", false},
		{"DEL", "private-access\x7f", false},
		{"Unicode", "private-access\u00e9", false},
		{"comma", "private-access,token", false},
		{"percent escape", "private-access%2B", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			mux := http.NewServeMux()
			issuer := httptest.NewTLSServer(mux)
			t.Cleanup(issuer.Close)
			mux.HandleFunc("GET /.well-known/oauth-authorization-server", func(w http.ResponseWriter, _ *http.Request) {
				writeTestResponse(t, w, `{"response_types_supported":["code"],"issuer":"`+issuer.URL+`","authorization_endpoint":"`+issuer.URL+`/authorize","token_endpoint":"`+issuer.URL+`/token","grant_types_supported":["authorization_code","refresh_token"],"token_endpoint_auth_methods_supported":["none"],"code_challenge_methods_supported":["S256"]}`)
			})
			const refresh = "opaque refresh value"
			mux.HandleFunc("POST /token", func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				if err := json.NewEncoder(w).Encode(map[string]any{
					"access_token": tc.token, "token_type": "bEaReR", "refresh_token": refresh, "expires_in": 3600,
				}); err != nil {
					t.Error(err)
				}
			})
			client, err := New(Config{Issuer: issuer.URL, ClientID: "native", Resource: "https://library.example/books", HTTPClient: issuer.Client()})
			if err != nil {
				t.Fatal(err)
			}
			check := func(t *testing.T, creds Credentials, err error) {
				t.Helper()
				if tc.valid {
					if err != nil || creds.AccessToken.Value() != tc.token || creds.RefreshToken.Value() != refresh || !creds.Expiry.After(time.Now()) {
						t.Fatalf("got %v, want valid credentials with original tokens and an expiry", err)
					}
					return
				}
				if !errors.Is(err, ErrInvalidResponse) || !creds.AccessToken.IsZero() || !creds.RefreshToken.IsZero() || !creds.Expiry.IsZero() {
					t.Fatalf("got %v, want ErrInvalidResponse and zero credentials", err)
				}
				if strings.Contains(err.Error(), "private-access") {
					t.Fatal("error exposed access token")
				}
			}
			t.Run("login", func(t *testing.T) {
				ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
				defer cancel()
				creds, err := client.Login(ctx, completeLoginCallback)
				check(t, creds, err)
			})
			t.Run("refresh", func(t *testing.T) {
				creds, err := client.Refresh(t.Context(), Credentials{RefreshToken: zlynauth.NewSecret("previous")}, RefreshOptions{})
				check(t, creds, err)
			})
		})
	}
}

func TestRefreshTokenSyntax(t *testing.T) {
	for _, tc := range []struct {
		name  string
		token string
		valid bool
	}{
		{"printable ASCII with space", "opaque refresh value !~", true},
		{"newline", "refresh\nvalue", false},
		{"carriage return", "refresh\rvalue", false},
		{"NUL", "refresh\x00value", false},
		{"DEL", "refresh\x7fvalue", false},
		{"non-ASCII", "refresh\u00e9value", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			mux := http.NewServeMux()
			issuer := httptest.NewTLSServer(mux)
			t.Cleanup(issuer.Close)
			mux.HandleFunc("GET /.well-known/oauth-authorization-server", func(w http.ResponseWriter, _ *http.Request) {
				writeTestResponse(t, w, `{"issuer":"`+issuer.URL+`","token_endpoint":"`+issuer.URL+`/token","grant_types_supported":["refresh_token"],"token_endpoint_auth_methods_supported":["none"]}`)
			})
			mux.HandleFunc("POST /token", func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				if err := json.NewEncoder(w).Encode(map[string]any{
					"access_token": "valid-access", "token_type": "Bearer", "refresh_token": tc.token, "expires_in": 3600,
				}); err != nil {
					t.Error(err)
				}
			})
			client, err := New(Config{Issuer: issuer.URL, ClientID: "native", Resource: "https://library.example/books", HTTPClient: issuer.Client()})
			if err != nil {
				t.Fatal(err)
			}
			creds, err := client.Refresh(t.Context(), Credentials{RefreshToken: zlynauth.NewSecret("previous")}, RefreshOptions{})
			if tc.valid {
				if err != nil || creds.RefreshToken.Value() != tc.token {
					t.Fatalf("got %v, want valid refresh token", err)
				}
				return
			}
			if !errors.Is(err, ErrInvalidResponse) || !creds.AccessToken.IsZero() || !creds.RefreshToken.IsZero() {
				t.Fatalf("got %v, want ErrInvalidResponse and zero credentials", err)
			}
		})
	}
}

func TestRevokeEmptyCredentialsMakesNoRequest(t *testing.T) {
	requests := 0
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		requests++
		w.WriteHeader(http.StatusInternalServerError)
	}))
	t.Cleanup(srv.Close)
	client, err := New(Config{Issuer: srv.URL, ClientID: "native", Resource: "https://library.example/books", HTTPClient: srv.Client()})
	if err != nil {
		t.Fatal(err)
	}
	if err := client.Revoke(t.Context(), Credentials{}); err != nil {
		t.Fatalf("Revoke(empty) = %v, want nil", err)
	}
	if requests != 0 {
		t.Fatalf("Revoke(empty) made %d network requests, want 0", requests)
	}
}
