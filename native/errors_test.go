package native_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/zanelyn/zlynauth"
	"github.com/zanelyn/zlynauth/native"
)

func TestMissingRefreshTokenReturnsLocalError(t *testing.T) {
	requests := 0
	client := deviceClient(t, nil, func(*http.Request) (*http.Response, error) {
		requests++
		return nil, errors.New("unexpected issuer request")
	})
	creds, err := client.Refresh(t.Context(), native.Credentials{AccessToken: zlynauth.NewSecret("access")})
	if err == nil || errors.Is(err, native.ErrInvalidGrant) || errors.Is(err, native.ErrInvalidResponse) ||
		errors.Is(err, native.ErrIssuerUnavailable) || requests != 0 || creds.AccessToken.Value() != "" ||
		creds.RefreshToken.Value() != "" || !creds.Expiry.IsZero() || creds.Scopes != nil {
		t.Fatalf("Refresh with missing refresh token returned %v after %d requests", err, requests)
	}
}

func TestRevocationErrorCategories(t *testing.T) {
	const metadata = `{"issuer":"` + deviceIssuer + `","revocation_endpoint":"https://issuer.example/revoke","revocation_endpoint_auth_methods_supported":["none"]}`
	for _, tc := range []struct {
		name                            string
		discoveryStatus, endpointStatus int
		document                        string
		want                            error
	}{
		{"omitted endpoint", 200, 0, `{"issuer":"` + deviceIssuer + `"}`, native.ErrRevocationUnavailable},
		{"discovery outage", 503, 0, "", native.ErrIssuerUnavailable},
		{"invalid metadata", 200, 0, `{}`, native.ErrInvalidResponse},
		{"invalid endpoint", 200, 0, strings.Replace(metadata, "https://issuer.example/revoke", "", 1), native.ErrInvalidResponse},
		{"incompatible authentication", 200, 0, strings.Replace(metadata, "none", "client_secret_basic", 1), native.ErrInvalidResponse},
		{"endpoint rejects request", 200, 400, metadata, native.ErrInvalidResponse},
		{"endpoint outage", 200, 503, metadata, native.ErrIssuerUnavailable},
		{"endpoint accepts request", 200, 200, metadata, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var paths []string
			client := deviceClient(t, nil, func(r *http.Request) (*http.Response, error) {
				paths = append(paths, r.URL.Path)
				if r.URL.Path == deviceMetadata {
					return deviceReply(tc.discoveryStatus, tc.document)
				}
				return deviceReply(tc.endpointStatus, "")
			})
			err := client.Revoke(t.Context(), native.Credentials{AccessToken: zlynauth.NewSecret("access")})
			wantPaths := []string{deviceMetadata}
			if tc.endpointStatus != 0 {
				wantPaths = append(wantPaths, "/revoke")
			}
			if !slices.Equal(paths, wantPaths) || !errors.Is(err, tc.want) ||
				errors.Is(err, native.ErrRevocationUnavailable) != errors.Is(tc.want, native.ErrRevocationUnavailable) {
				t.Fatalf("Revoke made requests %v, returned %v", paths, err)
			}
		})
	}
}

func TestRefreshErrorCategories(t *testing.T) {
	const rejected = `{"error":"invalid_grant","error_description":"private-provider-detail","error_uri":"https://private.example"}`
	for _, tt := range []struct {
		name        string
		status      int
		contentType string
		body        string
		want        error
	}{
		{"rejected grant", 400, "application/json; charset=UTF-8", rejected, native.ErrInvalidGrant},
		{"plain text", 400, "text/plain", rejected, native.ErrInvalidResponse},
		{"wrong status", 401, "application/json", rejected, native.ErrInvalidResponse},
		{"unknown error", 400, "application/json", `{"error":"private-code"}`, native.ErrInvalidResponse},
		{"wrong field case", 400, "application/json", `{"ERROR":"invalid_grant"}`, native.ErrInvalidResponse},
		{"ambiguous error", 400, "application/json", `{"error":"invalid_request","error":"invalid_grant"}`, native.ErrInvalidResponse},
		{"ambiguous token", 400, "application/json", `{"error":"invalid_grant","access_token":"private-token"}`, native.ErrInvalidResponse},
		{"unrecognized success", 200, "application/json", rejected, native.ErrInvalidResponse},
		{"success with error", 200, "application/json", `{"access_token":"secret","token_type":"Bearer","error":"invalid_grant"}`, native.ErrInvalidResponse},
		{"malformed error body", 400, "application/json", rejected + " private-malformed", native.ErrInvalidResponse},
		{"oversized error body", 400, "application/json", rejected + strings.Repeat(" ", 1<<20), native.ErrInvalidResponse},
		{"issuer outage", 503, "application/json", rejected, native.ErrIssuerUnavailable},
		{"issuer timeout", 408, "application/json", rejected, native.ErrIssuerUnavailable},
		{"provider temporarily unavailable", 400, "application/json", `{"error":"temporarily_unavailable"}`, native.ErrIssuerUnavailable},
		{"grant error mixed with an ID token", 400, "application/json", `{"error":"invalid_grant","id_token":"test"}`, native.ErrInvalidResponse},
		{"rate limited", 429, "text/plain", "private-rate-limit", native.ErrIssuerUnavailable},
	} {
		t.Run(tt.name, func(t *testing.T) {
			var requests atomic.Int32
			client := refreshClient(t, "/token", func(w http.ResponseWriter, _ *http.Request) {
				requests.Add(1)
				w.Header().Set("Content-Type", tt.contentType)
				w.WriteHeader(tt.status)
				if _, err := io.WriteString(w, tt.body); err != nil && tt.name != "oversized error body" {
					t.Error("failed writing fixture response")
				}
			}, nil)
			credentials, err := client.Refresh(t.Context(), native.Credentials{RefreshToken: zlynauth.NewSecret("private-refresh")})
			if !errors.Is(err, tt.want) || credentials.AccessToken.Value() != "" || credentials.RefreshToken.Value() != "" {
				t.Fatalf("refresh returned %v, want %v and empty credentials", err, tt.want)
			}
			if requests.Load() != 1 || strings.Contains(fmt.Sprintf("%v %#v", err, err), "private") {
				t.Fatal("refresh replayed a request or exposed provider details")
			}
		})
	}
}

func TestRefreshPreservesCancellationAndHTTPTimeout(t *testing.T) {
	for _, path := range []string{"/.well-known/oauth-authorization-server", "/token"} {
		t.Run(path, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			client := refreshClient(t, path, func(_ http.ResponseWriter, r *http.Request) {
				if err := r.ParseForm(); err != nil {
					t.Error("failed reading fixture request")
				}
				cancel()
				<-r.Context().Done()
			}, nil)
			old := native.Credentials{RefreshToken: zlynauth.NewSecret("refresh")}
			if _, err := client.Refresh(ctx, old); !errors.Is(err, context.Canceled) || errors.Is(err, native.ErrIssuerUnavailable) {
				t.Fatalf("refresh returned %v after cancellation", err)
			}

			client = refreshClient(t, path, func(_ http.ResponseWriter, r *http.Request) {
				if err := r.ParseForm(); err != nil {
					t.Error("failed reading fixture request")
				}
				<-r.Context().Done()
			}, func(c *http.Client) { c.Timeout = 250 * time.Millisecond })
			if _, err := client.Refresh(t.Context(), old); !errors.Is(err, context.DeadlineExceeded) || !errors.Is(err, native.ErrIssuerUnavailable) {
				t.Fatalf("refresh returned %v after HTTP timeout", err)
			}
		})
	}
}

type cancelOnCloseBody struct {
	io.Reader
	cancel context.CancelFunc
}

func (b cancelOnCloseBody) Close() error {
	b.cancel()
	return nil
}

func TestUnavailableStatusPreservesCancellationDuringBodyClose(t *testing.T) {
	for _, tc := range []struct {
		name string
		path string
		call func(context.Context, *native.Client) error
	}{
		{
			name: "refresh",
			path: "/token",
			call: func(ctx context.Context, c *native.Client) error {
				creds, err := c.Refresh(ctx, native.Credentials{RefreshToken: zlynauth.NewSecret("refresh")})
				if creds.AccessToken.Value() != "" || creds.RefreshToken.Value() != "" {
					t.Fatal("canceled refresh returned credentials")
				}
				return err
			},
		},
		{
			name: "revoke",
			path: "/revoke",
			call: func(ctx context.Context, c *native.Client) error {
				return c.Revoke(ctx, native.Credentials{AccessToken: zlynauth.NewSecret("access")})
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			client := deviceClient(t, nil, func(r *http.Request) (*http.Response, error) {
				if r.URL.Path == deviceMetadata {
					return deviceReply(http.StatusOK, deviceDocument)
				}
				if r.URL.Path != tc.path {
					t.Fatalf("unexpected request path %q", r.URL.Path)
				}
				return &http.Response{
					StatusCode: http.StatusServiceUnavailable,
					Header:     http.Header{"Content-Type": {"application/json"}},
					Body:       cancelOnCloseBody{Reader: strings.NewReader(""), cancel: cancel},
					Request:    r,
				}, nil
			})
			if err := tc.call(ctx, client); !errors.Is(err, context.Canceled) || errors.Is(err, native.ErrIssuerUnavailable) {
				t.Fatalf("%s returned %v after cancellation during Body.Close", tc.name, err)
			}
		})
	}
}

func refreshClient(t *testing.T, path string, handler http.HandlerFunc, configure func(*http.Client)) *native.Client {
	t.Helper()
	mux := http.NewServeMux()
	issuer := httptest.NewTLSServer(mux)
	t.Cleanup(issuer.Close)
	mux.HandleFunc(path, handler)
	const discovery = "/.well-known/oauth-authorization-server"
	if path != discovery {
		mux.HandleFunc(discovery, func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			if err := json.NewEncoder(w).Encode(map[string]any{
				"issuer": issuer.URL, "token_endpoint": issuer.URL + "/token",
				"grant_types_supported":                 []string{"refresh_token"},
				"token_endpoint_auth_methods_supported": []string{"none"},
			}); err != nil {
				t.Error("failed writing fixture metadata")
			}
		})
	}
	transport := issuer.Client()
	if configure != nil {
		configure(transport)
	}
	client, err := native.New(native.Config{
		Issuer: issuer.URL, ClientID: "reader", Resource: "https://catalog.example/catalog", HTTPClient: transport,
	})
	if err != nil {
		t.Fatal(err)
	}
	return client
}
