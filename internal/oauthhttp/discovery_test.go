package oauthhttp_test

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

	"github.com/zanelyn/zlynauth/internal/oauthhttp"
)

type discoveryDocument struct {
	oauthhttp.IssuerMetadata
	Token string `json:"token_endpoint"`
}

func TestDiscoverOIDCFallback(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		name           string
		metadataStatus int
		wrongIssuer    bool
		wantFallback   bool
		wantOK         bool
	}{
		{"missing RFC 8414", 404, false, true, true},
		{"unsupported metadata method", 405, false, true, true},
		{"wrong fallback issuer", 404, true, true, false},
		{"issuer outage", 503, false, false, false},
		{"mismatched RFC 8414 issuer", 200, true, false, false},
		{"forbidden RFC 8414 route", 403, false, false, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			mux := http.NewServeMux()
			server := httptest.NewTLSServer(mux)
			t.Cleanup(server.Close)
			issuer := server.URL + "/tenant"
			advertised := issuer
			if tt.wrongIssuer {
				advertised += "/other"
			}
			metadata := func(w http.ResponseWriter) {
				w.Header().Set("Content-Type", "application/json")
				if err := json.NewEncoder(w).Encode(map[string]string{"issuer": advertised, "token_endpoint": server.URL + "/token"}); err != nil {
					t.Error(err)
				}
			}
			mux.HandleFunc("GET /.well-known/oauth-authorization-server/tenant", func(w http.ResponseWriter, _ *http.Request) {
				if tt.metadataStatus == 200 {
					metadata(w)
					return
				}
				w.WriteHeader(tt.metadataStatus)
			})
			var fallback atomic.Bool
			mux.HandleFunc("GET /tenant/.well-known/openid-configuration", func(w http.ResponseWriter, _ *http.Request) { fallback.Store(true); metadata(w) })
			meta, err := oauthhttp.Discover[discoveryDocument](t.Context(), oauthhttp.Client(server.Client()), issuer, oauthhttp.ParseIssuer(issuer))
			if (err == nil) != tt.wantOK || fallback.Load() != tt.wantFallback {
				t.Fatalf("fallback=%t err=%v", fallback.Load(), err)
			}
			if tt.wantOK && (meta.Issuer != issuer || meta.Token != server.URL+"/token") {
				t.Fatalf("decoded metadata = %+v", meta)
			}
			if !tt.wantOK && meta != (discoveryDocument{}) {
				t.Fatal("failed discovery exposed metadata")
			}
			if tt.metadataStatus == 503 && !errors.Is(err, oauthhttp.ErrUnavailable) {
				t.Fatalf("outage error %v", err)
			}
		})
	}
}

func TestDiscoveryPreservesIssuerIdentifier(t *testing.T) {
	const issuer = "HTTPS://issuer.example/tenant%2fname/"
	parsed := oauthhttp.ParseIssuer(issuer)
	if parsed == nil {
		t.Fatal("valid issuer failed validation")
	}
	for _, advertised := range []string{issuer, parsed.String(), strings.TrimSuffix(issuer, "/")} {
		client := oauthhttp.Client(&http.Client{Transport: discoveryTransport(func(req *http.Request) (*http.Response, error) {
			if got := req.URL.EscapedPath(); got != "/.well-known/oauth-authorization-server/tenant%2fname" {
				t.Errorf("discovery path %q", got)
			}
			body := io.NopCloser(strings.NewReader(fmt.Sprintf(`{"issuer":%q}`, advertised)))
			return &http.Response{StatusCode: http.StatusOK, Header: http.Header{"Content-Type": {"application/json"}}, Body: body, Request: req}, nil
		})})
		_, err := oauthhttp.Discover[discoveryDocument](t.Context(), client, issuer, parsed)
		if (err == nil) != (advertised == issuer) {
			t.Fatalf("metadata issuer %q returned %v", advertised, err)
		}
	}
}

func TestParseIssuerRejectsInvalidIdentifiers(t *testing.T) {
	for _, issuer := range []string{"", "/issuer", "http://issuer.example", "https:///issuer",
		"https://user@issuer.example", "https://issuer.example?", "https://issuer.example?x=1",
		"https://issuer.example/#", "https://issuer.example/#x", `https://issuer.example/a\b`, "https://%"} {
		if oauthhttp.ParseIssuer(issuer) != nil {
			t.Errorf("accepted invalid issuer %q", issuer)
		}
	}
}

func TestDiscoveryUsesExactJSONMemberNames(t *testing.T) {
	for _, tc := range []struct {
		name, members string
		valid         bool
	}{
		{"duplicate issuer", `"issuer":%[1]q,"issuer":%[1]q`, false},
		{"different case", `"Issuer":%[1]q`, false},
		{"duplicate token endpoint", `"issuer":%[1]q,"token_endpoint":"/token","token_endpoint":"/token"`, false},
		{"wrong field type", `"issuer":%[1]q,"token_endpoint":[]`, false},
		{"issuer and extension", `"issuer":%[1]q,"extension":{"enabled":true}`, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			mux := http.NewServeMux()
			server := httptest.NewTLSServer(mux)
			t.Cleanup(server.Close)
			document := fmt.Sprintf("{"+tc.members+"}", server.URL)
			mux.HandleFunc("GET /.well-known/oauth-authorization-server", func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				if _, err := io.WriteString(w, document); err != nil {
					t.Error(err)
				}
			})
			meta, err := oauthhttp.Discover[discoveryDocument](t.Context(), oauthhttp.Client(server.Client()), server.URL, oauthhttp.ParseIssuer(server.URL))
			if tc.valid && (err != nil || meta.Issuer != server.URL) || !tc.valid && err == nil {
				t.Fatalf("discovery returned %+v, %v", meta, err)
			}
		})
	}
}

func TestDiscoveryCancellationStopsFallback(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	var requests int
	client := oauthhttp.Client(&http.Client{Transport: discoveryTransport(func(req *http.Request) (*http.Response, error) {
		requests++
		cancel()
		return &http.Response{StatusCode: http.StatusNotFound, Body: http.NoBody, Request: req}, nil
	})})
	if _, err := oauthhttp.Discover[discoveryDocument](ctx, client, "https://issuer.example", oauthhttp.ParseIssuer("https://issuer.example")); !errors.Is(err, context.Canceled) || requests != 1 {
		t.Fatalf("discovery returned %v after %d requests", err, requests)
	}
}

func TestDiscoveryDoesNotReuseMetadata(t *testing.T) {
	const issuer = "https://issuer.example"
	responses := []string{
		`{"issuer":"` + issuer + `","token_endpoint":"https://issuer.example/token"}`,
		`{"issuer":"` + issuer + `"}`,
		`{"token_endpoint":"https://other.example/token"}`,
		`null`,
	}
	client := oauthhttp.Client(&http.Client{Transport: discoveryTransport(func(req *http.Request) (*http.Response, error) {
		body := io.NopCloser(strings.NewReader(responses[0]))
		responses = responses[1:]
		return &http.Response{StatusCode: http.StatusOK, Header: http.Header{"Content-Type": {"application/json"}}, Body: body, Request: req}, nil
	})})
	for _, tc := range []struct {
		wantToken string
		valid     bool
	}{{issuer + "/token", true}, {"", true}, {"", false}, {"", false}} {
		meta, err := oauthhttp.Discover[discoveryDocument](t.Context(), client, issuer, oauthhttp.ParseIssuer(issuer))
		if tc.valid && (err != nil || meta.Issuer != issuer || meta.Token != tc.wantToken) ||
			!tc.valid && (err == nil || meta != (discoveryDocument{})) {
			t.Fatalf("discovery returned %+v, %v", meta, err)
		}
	}
}

type discoveryTransport func(*http.Request) (*http.Response, error)

func (f discoveryTransport) RoundTrip(req *http.Request) (*http.Response, error) { return f(req) }
