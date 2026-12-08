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
	"testing/iotest"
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
	creds, err := client.Refresh(t.Context(), native.Credentials{AccessToken: zlynauth.NewSecret("access")}, native.RefreshOptions{})
	if err == nil || errors.Is(err, native.ErrInvalidGrant) || errors.Is(err, native.ErrInvalidResponse) ||
		errors.Is(err, native.ErrIssuerUnavailable) || requests != 0 || !creds.AccessToken.IsZero() ||
		!creds.RefreshToken.IsZero() || !creds.Expiry.IsZero() || creds.Scopes != nil {
		t.Fatalf("Refresh with missing refresh token returned %v after %d requests", err, requests)
	}
}

func TestInvalidRefreshScopeMakesNoRequest(t *testing.T) {
	client := deviceClient(t, nil, func(*http.Request) (*http.Response, error) {
		t.Fatal("contacted issuer for an invalid scope")
		return nil, nil
	})
	for _, tc := range []struct {
		name              string
		stored, requested []string
		omit              bool
	}{
		{"stored", []string{"invalid scope"}, nil, false},
		{"requested", []string{"read"}, []string{"invalid scope"}, false},
		{"explicit and omitted", []string{"read"}, []string{"read"}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			old := native.Credentials{RefreshToken: zlynauth.NewSecret("refresh"), Scopes: tc.stored}
			got, err := client.Refresh(t.Context(), old, native.RefreshOptions{Scopes: tc.requested, OmitScope: tc.omit})
			if err == nil || errors.Is(err, native.ErrInvalidScope) || errors.Is(err, native.ErrInvalidGrant) ||
				!got.AccessToken.IsZero() || !got.RefreshToken.IsZero() {
				t.Fatalf("expected local scope validation failure, got %v", err)
			}
		})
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
		{"malformed grant rejection detail", 400, "application/json", `{"error":"invalid_grant","error_description":"private\ntext"}`, native.ErrInvalidResponse},
		{"malformed grant rejection URI", 400, "application/json", `{"error":"invalid_grant","error_uri":"private?q=%ZZ"}`, native.ErrInvalidResponse},
		{"rejected scopes", 400, "application/json", `{"error":"invalid_scope","error_description":"private-provider-detail"}`, native.ErrInvalidScope},
		{"rejected scopes with invalid media type", 400, "text/plain", `{"error":"invalid_scope"}`, native.ErrInvalidResponse},
		{"rejected scopes with wrong status", 401, "application/json", `{"error":"invalid_scope"}`, native.ErrInvalidResponse},
		{"rejected scopes mixed with a token", 400, "application/json", `{"error":"invalid_scope","access_token":"private-token"}`, native.ErrInvalidResponse},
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
			credentials, err := client.Refresh(t.Context(), native.Credentials{RefreshToken: zlynauth.NewSecret("private-refresh")}, native.RefreshOptions{})
			if !errors.Is(err, tt.want) || !credentials.AccessToken.IsZero() || !credentials.RefreshToken.IsZero() {
				t.Fatalf("refresh returned %v, want %v and empty credentials", err, tt.want)
			}
			if errors.Is(err, native.ErrInvalidGrant) != errors.Is(tt.want, native.ErrInvalidGrant) ||
				errors.Is(err, native.ErrInvalidScope) != errors.Is(tt.want, native.ErrInvalidScope) {
				t.Fatal("refresh confused a rejected grant with a scope rejection")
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
			if _, err := client.Refresh(ctx, old, native.RefreshOptions{}); !errors.Is(err, context.Canceled) || errors.Is(err, native.ErrIssuerUnavailable) {
				t.Fatalf("refresh returned %v after cancellation", err)
			}

			client = refreshClient(t, path, func(_ http.ResponseWriter, r *http.Request) {
				if err := r.ParseForm(); err != nil {
					t.Error("failed reading fixture request")
				}
				<-r.Context().Done()
			}, func(c *http.Client) { c.Timeout = 250 * time.Millisecond })
			if _, err := client.Refresh(t.Context(), old, native.RefreshOptions{}); !errors.Is(err, context.DeadlineExceeded) || !errors.Is(err, native.ErrIssuerUnavailable) {
				t.Fatalf("refresh returned %v after HTTP timeout", err)
			}
		})
	}
}

type grantResponseBody struct {
	io.Reader
	close func() error
}

func (b grantResponseBody) Close() error { return b.close() }

func TestRefreshResponseCloseError(t *testing.T) {
	const success = `{"access_token":"issued","token_type":"Bearer","refresh_token":"rotated"}`
	const rejected = `{"error":"invalid_grant"}`
	for _, tc := range []struct {
		name, body string
		status     int
		readErr    error
		short      bool
		want       error
	}{
		{"issued", success, 200, nil, false, nil},
		{"rejected", rejected, 400, nil, false, native.ErrInvalidGrant},
		{"interrupted grant", success, 200, io.ErrUnexpectedEOF, false, native.ErrIssuerUnavailable},
		{"short rejection", rejected, 400, nil, true, native.ErrIssuerUnavailable},
		{"invalid JSON", `{"error":"invalid_grant"`, 400, nil, false, native.ErrInvalidResponse},
	} {
		t.Run(tc.name, func(t *testing.T) {
			closes := 0
			client := deviceClient(t, nil, func(r *http.Request) (*http.Response, error) {
				if r.URL.Path == deviceMetadata {
					return deviceReply(http.StatusOK, deviceDocument)
				}
				if r.URL.Path != "/token" {
					t.Fatalf("unexpected path %s", r.URL.Path)
				}
				var reader io.Reader = strings.NewReader(tc.body)
				if tc.readErr != nil {
					reader = io.MultiReader(reader, iotest.ErrReader(tc.readErr))
				}
				length := int64(len(tc.body))
				if tc.short {
					length++
				}
				return &http.Response{
					StatusCode: tc.status, Header: http.Header{"Content-Type": {"application/json"}},
					ContentLength: length,
					Body: grantResponseBody{reader, func() error {
						closes++
						return errors.New("private cleanup error")
					}},
					Request: r,
				}, nil
			})
			old := native.Credentials{RefreshToken: zlynauth.NewSecret("original")}
			got, err := client.Refresh(t.Context(), old, native.RefreshOptions{})
			if closes != 1 || !errors.Is(err, tc.want) {
				t.Fatalf("closes = %d, refresh error = %v, want %v", closes, err, tc.want)
			}
			if tc.want == nil {
				if got.AccessToken.Value() != "issued" || got.RefreshToken.Value() != "rotated" {
					t.Fatal("lost issued credentials after a close error")
				}
			} else if !got.AccessToken.IsZero() || !got.RefreshToken.IsZero() || strings.Contains(err.Error(), "private") {
				t.Fatal("failed refresh returned credentials or private transport details")
			}
		})
	}
}

func TestIssuerResponseDuringBodyCloseCancellation(t *testing.T) {
	for _, tc := range []struct {
		name, path, body string
		status           int
		want             error
	}{
		{"refresh successful", "/token", `{"access_token":"access","token_type":"Bearer","refresh_token":"rotated"}`, http.StatusOK, nil},
		{"refresh rejected", "/token", `{"error":"invalid_grant"}`, http.StatusBadRequest, native.ErrInvalidGrant},
		{"refresh unavailable", "/token", "", http.StatusServiceUnavailable, context.Canceled},
		{"revoke successful", "/revoke", "", http.StatusOK, nil},
		{"revoke rejected", "/revoke", "", http.StatusBadRequest, native.ErrInvalidResponse},
		{"revoke unavailable", "/revoke", "", http.StatusServiceUnavailable, context.Canceled},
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
					StatusCode: tc.status,
					Header:     http.Header{"Content-Type": {"application/json"}},
					Body: grantResponseBody{strings.NewReader(tc.body), func() error {
						cancel()
						return nil
					}},
					Request: r,
				}, nil
			})
			old := native.Credentials{RefreshToken: zlynauth.NewSecret("refresh")}
			var err error
			if tc.path == "/token" {
				var updated native.Credentials
				updated, err = client.Refresh(ctx, old, native.RefreshOptions{})
				if tc.want == nil {
					if updated.AccessToken.Value() != "access" || updated.RefreshToken.Value() != "rotated" {
						t.Fatal("lost issued credentials when closing the response")
					}
				} else if !updated.AccessToken.IsZero() || !updated.RefreshToken.IsZero() {
					t.Fatal("unsuccessful refresh returned credentials")
				}
			} else {
				err = client.Revoke(ctx, old)
			}
			if ctx.Err() != context.Canceled || !errors.Is(err, tc.want) || errors.Is(err, native.ErrIssuerUnavailable) {
				t.Fatalf("got %v after cancellation during Body.Close, want %v", err, tc.want)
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
