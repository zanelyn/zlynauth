package main

import (
	"bytes"
	"encoding/json"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/zanelyn/zlynauth"
	"github.com/zanelyn/zlynauth/resource"
)

func TestCatalog(t *testing.T) {
	const catalogURI = "https://catalog.example/tenant/catalog"
	const privateDiagnostic = "fixture-upstream-diagnostic"
	const discovery = `resource_metadata="https://catalog.example/.well-known/oauth-protected-resource/tenant/catalog", scope="catalog:read"`
	var logs bytes.Buffer
	previous, flags := log.Writer(), log.Flags()
	log.SetOutput(&logs)
	log.SetFlags(0)
	t.Cleanup(func() {
		log.SetOutput(previous)
		log.SetFlags(flags)
	})
	mux := http.NewServeMux()
	server := httptest.NewTLSServer(mux)
	t.Cleanup(server.Close)
	mux.HandleFunc("GET /.well-known/oauth-authorization-server", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if err := json.NewEncoder(w).Encode(map[string]string{"issuer": server.URL, "introspection_endpoint": server.URL + "/inspect"}); err != nil {
			t.Error(err)
		}
	})
	var introspections atomic.Int32
	mux.HandleFunc("POST /inspect", func(w http.ResponseWriter, r *http.Request) {
		introspections.Add(1)
		c, p, ok := r.BasicAuth()
		if !ok || c != "catalog" || p != "fixture" {
			t.Error("missing catalog authentication")
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		token := r.PostFormValue("token")
		if token == "authentication-rejected" {
			w.Header().Set("WWW-Authenticate", `Basic realm="`+privateDiagnostic+`"`)
			w.WriteHeader(http.StatusUnauthorized)
			if _, err := io.WriteString(w, privateDiagnostic); err != nil {
				t.Error(err)
			}
			return
		}
		if token == "unavailable" {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		audience := catalogURI
		if token == "other-audience" {
			audience = "https://other.example/"
		}
		scope := "catalog:read"
		if token == "insufficient" {
			scope = "catalog:reader"
		}
		result := struct {
			Active   bool   `json:"active"`
			Scope    string `json:"scope"`
			Subject  string `json:"sub"`
			Audience string `json:"aud"`
			Expires  int64  `json:"exp"`
		}{
			token != "inactive", scope, "reader", audience, time.Now().Add(time.Hour).Unix(),
		}
		w.Header().Set("Content-Type", "application/json")
		if err := json.NewEncoder(w).Encode(result); err != nil {
			t.Error(err)
		}
	})
	issuer, err := resource.Discover(t.Context(), resource.IssuerConfig{Issuer: server.URL, Mode: resource.Introspection, HTTPClient: server.Client()})
	if err != nil {
		t.Fatal(err)
	}
	v, err := issuer.Verifier(resource.Config{Audience: catalogURI, ClientID: "catalog", ClientSecret: zlynauth.NewSecret("fixture")})
	if err != nil {
		t.Fatal(err)
	}
	meta, err := resource.NewMetadata(catalogURI, server.URL, catalogScope)
	if err != nil {
		t.Fatal(err)
	}
	handler, err := catalogRoutes(v, meta)
	if err != nil {
		t.Fatal(err)
	}
	missing := httptest.NewRecorder()
	handler.ServeHTTP(missing, httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/catalog", nil))
	if missing.Code != http.StatusNotFound {
		t.Fatalf("unconfigured catalog path returned HTTP %d", missing.Code)
	}
	res := httptest.NewRecorder()
	handler.ServeHTTP(res, httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/.well-known/oauth-protected-resource/tenant/catalog", nil))
	var doc resource.Metadata
	if err := json.Unmarshal(res.Body.Bytes(), &doc); err != nil {
		t.Fatal(err)
	}
	if res.Code != http.StatusOK || res.Header().Get("Content-Type") != "application/json" || doc.Resource != catalogURI ||
		len(doc.AuthorizationServers) != 1 || doc.AuthorizationServers[0] != server.URL ||
		len(doc.ScopesSupported) != 1 || doc.ScopesSupported[0] != catalogScope ||
		len(doc.BearerMethodsSupported) != 1 || doc.BearerMethodsSupported[0] != "header" {
		t.Fatal("incorrect catalog metadata")
	}
	for _, tc := range []struct {
		token     string
		status    int
		challenge string
	}{
		{"", 401, "Bearer " + discovery},
		{"active", 200, ""},
		{"other-audience", 401, `Bearer error="invalid_token", ` + discovery},
		{"inactive", 401, `Bearer error="invalid_token", ` + discovery},
		{"two credentials", 400, `Bearer error="invalid_request", ` + discovery},
		{"insufficient", 403, `Bearer error="insufficient_scope", ` + discovery},
		{"unavailable", 503, ""},
		{"authentication-rejected", 503, ""},
	} {
		r := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/tenant/catalog", nil)
		if tc.token != "" {
			r.Header.Set("Authorization", "Bearer "+tc.token)
		}
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, r)
		if w.Code != tc.status || w.Header().Get("WWW-Authenticate") != tc.challenge {
			t.Errorf("%s: status=%d challenge=%q", tc.token, w.Code, w.Header().Get("WWW-Authenticate"))
		}
		if w.Code == http.StatusOK && w.Body.String() != "{\"count\":4}\n" {
			t.Error("unexpected catalog")
		}
		if w.Code == http.StatusServiceUnavailable && w.Body.Len() != 0 {
			t.Error("service unavailable response carried diagnostics")
		}
	}
	if logs.String() != "introspection client authentication rejected\n" {
		t.Error("expected a single redacted client authentication diagnostic")
	}

	before := introspections.Load()
	for _, tc := range []struct {
		name      string
		headers   []string
		status    int
		challenge string
	}{
		{"duplicate authorization headers", []string{"Bearer first", "Bearer second"}, 400, `Bearer error="invalid_request", ` + discovery},
		{"bare non-bearer scheme", []string{"Basic"}, 401, "Bearer " + discovery},
		{"non-bearer scheme with credentials", []string{"Basic dXNlcjpwYXNz"}, 401, "Bearer " + discovery},
		{"bearer without token", []string{"Bearer"}, 400, `Bearer error="invalid_request", ` + discovery},
		{"bearer with tab separator", []string{"Bearer\tactive"}, 400, `Bearer error="invalid_request", ` + discovery},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/tenant/catalog", nil)
			for _, h := range tc.headers {
				r.Header.Add("Authorization", h)
			}
			w := httptest.NewRecorder()
			handler.ServeHTTP(w, r)
			if w.Code != tc.status || w.Header().Get("WWW-Authenticate") != tc.challenge {
				t.Errorf("status=%d challenge=%q, want %d %q", w.Code, w.Header().Get("WWW-Authenticate"), tc.status, tc.challenge)
			}
		})
	}
	if introspections.Load() != before {
		t.Fatal("malformed or non-Bearer Authorization headers triggered introspection")
	}
}

type issuerTransport func(*http.Request) (*http.Response, error)

func (f issuerTransport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestDiscoveryStartupBudgetAllowsDelayedFallback(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const issuer = "https://issuer.example/tenant"
		client, err := trustedClient("")
		if err != nil || client.Timeout != 10*time.Second {
			t.Fatalf("issuer HTTP client did not set the direct request timeout: %v", err)
		}
		var routes []string
		client.Transport = issuerTransport(func(r *http.Request) (*http.Response, error) {
			routes = append(routes, r.URL.Path)
			select {
			case <-r.Context().Done():
				return nil, r.Context().Err()
			case <-time.After(6 * time.Second):
			}
			if len(routes) == 1 {
				return &http.Response{StatusCode: http.StatusNotFound, Body: http.NoBody}, nil
			}
			return &http.Response{StatusCode: http.StatusOK, Header: http.Header{"Content-Type": {"application/json"}}, Body: io.NopCloser(strings.NewReader(
				`{"issuer":"` + issuer + `","jwks_uri":"` + issuer + `/keys"}`,
			))}, nil
		})
		_, err = discoverIssuer(t.Context(), resource.IssuerConfig{Issuer: issuer, Mode: resource.JWKS, HTTPClient: client})
		if err != nil || strings.Join(routes, ",") != "/.well-known/oauth-authorization-server/tenant,/tenant/.well-known/openid-configuration" {
			t.Fatalf("delayed discovery fallback returned %v via %v", err, routes)
		}
	})
}

func TestCatalogRejectsUnroutableConfiguration(t *testing.T) {
	t.Parallel()
	for _, uri := range []string{
		"https://catalog.example/a/../b",
		"https://catalog.example/a/%2e/b",
		"https://catalog.example/a/%2E%2e",
		"https://catalog.example/a/.%2E/b",
		"https://catalog.example/a//b",
		"https://catalog.example/books?filter=new",
	} {
		meta, err := resource.NewMetadata(uri, "https://issuer.example", catalogScope)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := catalogRoutes(nil, meta); err == nil {
			t.Errorf("accepted unroutable catalog URI %q", uri)
		}
	}
}

func TestCatalogRoutesEncodedDotInFilename(t *testing.T) {
	t.Parallel()
	const uri = "https://catalog.example/tenant/books%2Ejson"
	meta, err := resource.NewMetadata(uri, "https://issuer.example", catalogScope)
	if err != nil {
		t.Fatal(err)
	}
	handler, err := catalogRoutes(nil, meta)
	if err != nil {
		t.Fatal(err)
	}
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, httptest.NewRequestWithContext(t.Context(), http.MethodGet, uri, nil))
	if w.Code != http.StatusUnauthorized {
		t.Fatalf("catalog request returned HTTP %d, want 401", w.Code)
	}
}

func TestCatalogRejectsQueryCredentialsBeforeRedirect(t *testing.T) {
	t.Parallel()
	meta, err := resource.NewMetadata("https://catalog.example/tenant/catalog", "https://issuer.example", catalogScope)
	if err != nil {
		t.Fatal(err)
	}
	handler, err := catalogRoutes(nil, meta)
	if err != nil {
		t.Fatal(err)
	}
	for _, target := range []string{
		"/tenant/catalog?access_token=private",
		"/tenant//catalog?access_token=private",
		"/tenant/./catalog?%61ccess_token=private",
		"/tenant/./catalog?access_token=%99&malformed=%zz",
		"/.well-known//oauth-protected-resource/tenant/catalog?access_token=private",
	} {
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, httptest.NewRequestWithContext(t.Context(), http.MethodGet, target, nil))
		if w.Code != http.StatusBadRequest || w.Header().Get("Location") != "" ||
			w.Header().Get("WWW-Authenticate") != `Bearer error="invalid_request", resource_metadata="`+meta.Location.String()+`", scope="catalog:read"` {
			t.Fatal("query credential did not produce a 400 challenge without a redirect")
		}
	}
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/tenant//catalog?filter=new", nil))
	if w.Code != http.StatusTemporaryRedirect || w.Header().Get("Location") != "/tenant/catalog?filter=new" {
		t.Fatal("ordinary query no longer permits a canonical redirect")
	}
}
