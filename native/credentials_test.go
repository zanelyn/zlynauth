package native_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/zanelyn/zlynauth"
	"github.com/zanelyn/zlynauth/native"
)

func TestRefreshPreservesOrReplacesToken(t *testing.T) {
	for _, replacement := range []string{"", "renewed"} {
		t.Run("replacement="+replacement, func(t *testing.T) {
			mux := http.NewServeMux()
			issuer := httptest.NewTLSServer(mux)
			defer issuer.Close()
			const resource = "https://catalog.example/catalog"
			mux.HandleFunc("/.well-known/oauth-authorization-server", func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				if err := json.NewEncoder(w).Encode(map[string]any{
					"issuer":                                issuer.URL,
					"authorization_endpoint":                []int{1},
					"token_endpoint":                        issuer.URL + "/token",
					"grant_types_supported":                 []string{"authorization_code", "refresh_token"},
					"token_endpoint_auth_methods_supported": []string{"client_secret_basic", "none"},
				}); err != nil {
					t.Error(err)
				}
			})
			mux.HandleFunc("/token", func(w http.ResponseWriter, r *http.Request) {
				if err := r.ParseForm(); err != nil || r.PostForm.Get("grant_type") != "refresh_token" ||
					r.PostForm.Get("client_id") != "reader" ||
					r.PostForm.Get("resource") != resource || r.PostForm.Get("refresh_token") != "previous" || r.PostForm.Has("scope") ||
					r.Header.Get("Authorization") != "" {
					t.Error("unexpected refresh grant")
				}
				response := map[string]string{"access_token": "fresh-access", "token_type": "bearer"}
				if replacement != "" {
					response["refresh_token"] = replacement
				}
				w.Header().Set("Content-Type", "application/json")
				if err := json.NewEncoder(w).Encode(response); err != nil {
					t.Error(err)
				}
			})
			c, err := native.New(native.Config{Issuer: issuer.URL, ClientID: "reader", Resource: resource, Scopes: []string{"catalog:read"}, HTTPClient: issuer.Client()})
			if err != nil {
				t.Fatal(err)
			}
			creds, err := c.Refresh(t.Context(), native.Credentials{RefreshToken: zlynauth.NewSecret("previous")}, native.RefreshOptions{})
			if err != nil {
				t.Fatal(err)
			}
			want := replacement
			if want == "" {
				want = "previous"
			}
			if creds.AccessToken.Value() != "fresh-access" || creds.RefreshToken.Value() != want || !creds.Expiry.IsZero() {
				t.Fatal("unexpected refreshed credentials")
			}
			payload, err := json.Marshal(creds)
			if err != nil {
				t.Fatal(err)
			}
			for _, diagnostic := range []string{string(payload), fmt.Sprintf("%+v %#v", creds, creds)} {
				if strings.Contains(diagnostic, "fresh-access") || strings.Contains(diagnostic, want) {
					t.Fatal("credentials disclosed in diagnostics")
				}
			}
			if err := c.Revoke(t.Context(), creds); !errors.Is(err, native.ErrRevocationUnavailable) {
				t.Fatalf("issuer omitted optional revocation endpoint: %v", err)
			}
		})
	}
}

func TestRefreshAcceptsImmediateExpiry(t *testing.T) {
	client := refreshClient(t, "/token", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if _, err := io.WriteString(w, `{"access_token":"access","token_type":"Bearer","expires_in":0,"refresh_token":"rotated"}`); err != nil {
			t.Error(err)
		}
	}, nil)
	start := time.Now()
	creds, err := client.Refresh(t.Context(), native.Credentials{RefreshToken: zlynauth.NewSecret("previous")}, native.RefreshOptions{})
	if err != nil || creds.AccessToken.Value() != "access" || creds.RefreshToken.Value() != "rotated" || creds.Expiry.Before(start) || creds.Expiry.After(time.Now()) {
		t.Fatalf("immediate expiry grant: expiry %v, err %v", creds.Expiry, err)
	}
}

func TestRefreshRejectsMalformedReplacementAndExpiry(t *testing.T) {
	for _, tc := range []struct{ name, fields string }{
		{"null refresh token", `"refresh_token":null`},
		{"empty refresh token", `"refresh_token":""`},
		{"non-string refresh token", `"refresh_token":42`},
		{"null expiry", `"expires_in":null`},
		{"negative expiry", `"expires_in":-1`},
		{"non-integer expiry", `"expires_in":"7200"`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			client := refreshClient(t, "/token", func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				if _, err := io.WriteString(w, `{"access_token":"access","token_type":"Bearer",`+tc.fields+`}`); err != nil {
					t.Error(err)
				}
			}, nil)
			old := native.Credentials{RefreshToken: zlynauth.NewSecret("previous")}
			creds, err := client.Refresh(t.Context(), old, native.RefreshOptions{})
			if !errors.Is(err, native.ErrInvalidResponse) || !creds.AccessToken.IsZero() || !creds.RefreshToken.IsZero() || !creds.Expiry.IsZero() {
				t.Fatalf("refresh returned %v, want ErrInvalidResponse with no credentials", err)
			}
		})
	}
}

func TestRevokeAfterOtherEndpointsAreWithdrawn(t *testing.T) {
	mux := http.NewServeMux()
	issuer := httptest.NewTLSServer(mux)
	t.Cleanup(issuer.Close)
	mux.HandleFunc("GET /.well-known/oauth-authorization-server", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if err := json.NewEncoder(w).Encode(map[string]any{
			"issuer": issuer.URL, "revocation_endpoint": issuer.URL + "/revoke?tenant=books",
			"revocation_endpoint_auth_methods_supported": []string{"none"},
		}); err != nil {
			t.Error(err)
		}
	})
	var requests atomic.Int32
	mux.HandleFunc("POST /revoke", func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		if r.URL.Query().Get("tenant") != "books" || r.PostFormValue("token_type_hint") != "refresh_token" || r.PostFormValue("token") != "previous" {
			t.Error("unexpected revocation request")
		}
		w.WriteHeader(http.StatusOK)
	})
	issuerClient := issuer.Client()
	transport := &revokeTransport{RoundTripper: issuerClient.Transport}
	issuerClient.Transport = transport
	c, err := native.New(native.Config{Issuer: issuer.URL, ClientID: "reader", Resource: "https://catalog.example/books", HTTPClient: issuerClient})
	if err != nil {
		t.Fatal(err)
	}
	if err := c.Revoke(t.Context(), native.Credentials{RefreshToken: zlynauth.NewSecret("previous")}); err != nil || requests.Load() != 1 {
		t.Fatalf("revocation returned %v after %d requests", err, requests.Load())
	}
	if transport.body == nil || transport.body.read || !transport.body.closed {
		t.Fatal("revocation response body should be closed without being read")
	}
}

type revokeTransport struct {
	http.RoundTripper
	body *revokeResponseBody
}

func (t *revokeTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	resp, err := t.RoundTripper.RoundTrip(req)
	if err == nil && req.URL.Path == "/revoke" {
		t.body = &revokeResponseBody{ReadCloser: resp.Body}
		resp.Body = t.body
	}
	return resp, err
}

type revokeResponseBody struct {
	io.ReadCloser
	read   bool
	closed bool
}

func (b *revokeResponseBody) Read([]byte) (int, error) {
	b.read = true
	return 0, errors.New("revocation body was read")
}

func (b *revokeResponseBody) Close() error {
	b.closed = true
	return b.ReadCloser.Close()
}

func TestLoginAndTokenFailuresExcludeUntrustedDetails(t *testing.T) {
	mux := http.NewServeMux()
	issuer := httptest.NewTLSServer(mux)
	defer issuer.Close()
	mux.HandleFunc("/.well-known/oauth-authorization-server", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if err := json.NewEncoder(w).Encode(map[string]any{
			"issuer": issuer.URL, "authorization_endpoint": issuer.URL + "/authorize", "token_endpoint": issuer.URL + "/token",
			"response_types_supported":              []string{"code"},
			"code_challenge_methods_supported":      []string{"S256"},
			"token_endpoint_auth_methods_supported": []string{"none"},
			"grant_types_supported":                 []string{"authorization_code", "refresh_token"},
		}); err != nil {
			t.Error(err)
		}
	})
	var tokenRequests atomic.Int32
	mux.HandleFunc("/token", func(w http.ResponseWriter, _ *http.Request) {
		tokenRequests.Add(1)
		w.WriteHeader(http.StatusBadRequest)
		if _, err := io.WriteString(w, "private-provider-detail"); err != nil {
			t.Error(err)
		}
	})
	c, err := native.New(native.Config{Issuer: issuer.URL, ClientID: "reader", Resource: "https://catalog.example/catalog", HTTPClient: issuer.Client()})
	if err != nil {
		t.Fatal(err)
	}
	var opened atomic.Bool
	_, err = c.Login(t.Context(), func(context.Context, string) error {
		opened.Store(true)
		return errors.New("private-browser-detail")
	})
	if !opened.Load() || err == nil || strings.Contains(err.Error(), "private") {
		t.Fatal("unsafe or missing browser error")
	}
	_, err = c.Refresh(t.Context(), native.Credentials{RefreshToken: zlynauth.NewSecret("private-refresh")}, native.RefreshOptions{})
	if tokenRequests.Load() != 1 || err == nil || strings.Contains(err.Error(), "private") {
		t.Fatal("unsafe or missing token error")
	}
}
