package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/zanelyn/zlynauth/native"
)

func TestDeviceInstructionsOnTerminal(t *testing.T) {
	for _, tc := range []struct{ uri, code string }{
		{"https://issuer.example/device", "A\x1b[2JB"}, {"https://issuer.example/\rspoof", "ABCD"},
		{"https://issuer.example/device", "A\u202eBCD"}, {"https://issuer.example/device", "A\nB"},
	} {
		var out bytes.Buffer
		if err := displayDevice(&out, tc.uri, tc.code); err == nil || out.Len() != 0 {
			t.Error("untrusted terminal instructions were displayed")
		}
	}
	var out bytes.Buffer
	if err := displayDevice(&out, "https://issuer.example/device", "AB-CD"); err != nil ||
		out.String() != "Verification URL: https://issuer.example/device\nUser code: AB-CD\n" {
		t.Error("the operator did not receive the original URL and user code")
	}
	for _, badURL := range []string{"https://issuer.example/\u202eauthorize", "https://issuer.example/a\nb", "https://issuer.example/\x1b[2J"} {
		out.Reset()
		if err := displayBrowserURL(&out, badURL); err == nil || out.Len() != 0 {
			t.Errorf("untrusted browser URL %q was displayed", badURL)
		}
	}
	out.Reset()
	if err := displayBrowserURL(&out, "https://issuer.example/authorize?state=ok"); err != nil ||
		out.String() != "Open this URL in your local browser: https://issuer.example/authorize?state=ok\n" {
		t.Error("the operator did not receive the original authorization URL")
	}
}

func TestReadCatalogUsesItsRegisteredScopeAndGrant(t *testing.T) {
	type scenario struct {
		name, body, scope  string
		expiresIn          *int
		revokeStatus       int
		exit               int
		output, diagnostic string
	}
	var current atomic.Pointer[scenario]
	var reads atomic.Int32
	mux := http.NewServeMux()
	issuer := httptest.NewTLSServer(mux)
	defer issuer.Close()
	api := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		reads.Add(1)
		if r.URL.Path != "/catalog" ||
			r.Header.Get("Authorization") != "Bearer access" {
			t.Error("expected a catalog request with the issued bearer")
		}
		if _, err := io.WriteString(w, current.Load().body); err != nil {
			t.Error(err)
		}
	}))
	defer api.Close()
	resource := api.URL + "/catalog"
	mux.HandleFunc("/.well-known/oauth-authorization-server", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		document := map[string]any{
			"issuer": issuer.URL, "authorization_endpoint": issuer.URL + "/authorize",
			"token_endpoint":                        issuer.URL + "/token",
			"response_types_supported":              []string{"code"},
			"code_challenge_methods_supported":      []string{"S256"},
			"token_endpoint_auth_methods_supported": []string{"none"},
		}
		if current.Load().revokeStatus != 0 {
			document["revocation_endpoint"] = issuer.URL + "/revoke"
			document["revocation_endpoint_auth_methods_supported"] = []string{"none"}
		}
		if err := json.NewEncoder(w).Encode(document); err != nil {
			t.Error(err)
		}
	})
	mux.HandleFunc("/authorize", func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		if q.Get("scope") != "catalog:read" || q.Get("client_id") != "catalog-reader" ||
			q.Get("resource") != resource || q.Get("code_challenge_method") != "S256" {
			t.Error("authorization failed to bind the catalog registration")
		}
		callback, err := url.Parse(q.Get("redirect_uri"))
		if err != nil || callback.Scheme != "http" || (callback.Hostname() != "127.0.0.1" && callback.Hostname() != "::1") ||
			callback.Port() == "" || callback.User != nil || callback.Path != "/callback" ||
			callback.RawQuery != "" || callback.Fragment != "" {
			http.Error(w, "invalid redirect", http.StatusBadRequest)
			return
		}
		callback.RawQuery = url.Values{"code": {"code"}, "state": {q.Get("state")}}.Encode()
		// #nosec G710 -- The test issuer just validated the loopback callback and ephemeral port.
		http.Redirect(w, r, callback.String(), http.StatusFound)
	})
	mux.HandleFunc("/token", func(w http.ResponseWriter, r *http.Request) {
		if err := r.ParseForm(); err != nil || r.PostForm.Get("code") != "code" ||
			r.PostForm.Get("resource") != resource ||
			r.PostForm.Get("client_id") != "catalog-reader" || r.PostForm.Get("code_verifier") == "" {
			t.Error("unexpected token exchange")
		}
		response := map[string]any{"access_token": "access", "token_type": "Bearer"}
		if scope := current.Load().scope; scope != "" {
			response["scope"] = scope
		}
		if exp := current.Load().expiresIn; exp != nil {
			response["expires_in"] = *exp
		}
		w.Header().Set("Content-Type", "application/json")
		if err := json.NewEncoder(w).Encode(response); err != nil {
			t.Error(err)
		}
	})
	var revoked atomic.Bool
	mux.HandleFunc("/revoke", func(w http.ResponseWriter, r *http.Request) {
		if err := r.ParseForm(); err != nil || r.PostForm.Get("token") != "access" || r.PostForm.Get("token_type_hint") != "access_token" {
			t.Error("unexpected revocation")
		}
		revoked.Store(true)
		w.WriteHeader(current.Load().revokeStatus)
	})
	open := func(_ context.Context, location string) error {
		req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, location, nil)
		if err != nil {
			return err
		}
		resp, err := issuer.Client().Do(req)
		if err != nil {
			return err
		}
		if err := resp.Body.Close(); err != nil {
			return err
		}
		if resp.StatusCode != http.StatusOK {
			return fmt.Errorf("browser status %d", resp.StatusCode)
		}
		return nil
	}
	const valid = `{"count":4}`
	atLimit := valid + strings.Repeat(" ", (1<<20)-len(valid))
	zeroExpiry := 0
	for _, tc := range []scenario{
		{name: "revocation succeeded", body: valid, revokeStatus: http.StatusOK, output: "4 books\n"},
		{name: "revocation unavailable", body: valid, exit: 1, output: "4 books\n", diagnostic: "Catalog read succeeded. The issuer did not advertise a revocation endpoint.\n"},
		{name: "revocation unconfirmed", body: valid, revokeStatus: http.StatusServiceUnavailable, exit: 1, output: "4 books\n", diagnostic: "Catalog read succeeded. Revocation could not be confirmed.\n"},
		{name: "invalid catalog and no revocation endpoint", body: "private catalog response", exit: 1, diagnostic: "Catalog request failed.\nThe issuer did not advertise a revocation endpoint.\n"},
		{name: "invalid catalog and rejected revocation", body: "private catalog response", revokeStatus: http.StatusServiceUnavailable, exit: 1, diagnostic: "Catalog request failed.\nRevocation could not be confirmed.\n"},
		{name: "exact size limit", body: atLimit, revokeStatus: http.StatusOK, output: "4 books\n"},
		{name: "oversize after valid JSON", body: atLimit + " ", revokeStatus: http.StatusOK, exit: 1, diagnostic: "Catalog request failed.\n"},
		{name: "second document", body: valid + valid, revokeStatus: http.StatusOK, exit: 1, diagnostic: "Catalog request failed.\n"},
		{name: "read scope missing", scope: "catalog:list", revokeStatus: http.StatusOK, exit: 1, diagnostic: "Catalog request failed.\n"},
		{name: "immediately expired grant", expiresIn: &zeroExpiry, revokeStatus: http.StatusOK, exit: 1, diagnostic: "Catalog request failed.\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			current.Store(&tc)
			revoked.Store(false)
			reads.Store(0)
			var output, diagnostics bytes.Buffer
			cfg := native.Config{Issuer: issuer.URL, Resource: resource, ClientID: "catalog-reader", HTTPClient: issuer.Client()}
			login := func(ctx context.Context, c *native.Client) (native.Credentials, error) { return c.Login(ctx, open) }
			exit := runCatalog(t.Context(), cfg, login, &output, &diagnostics)
			if exit != tc.exit || output.String() != tc.output || diagnostics.String() != tc.diagnostic || revoked.Load() != (tc.revokeStatus != 0) {
				t.Fatalf("catalog read: exit %d, output %q, diagnostics %q, revocation requested %t", exit, output.String(), diagnostics.String(), revoked.Load())
			}
			wantRead := (tc.scope == "" || tc.scope == "catalog:read") && tc.expiresIn == nil
			if (reads.Load() > 0) != wantRead {
				t.Fatal("catalog request did not respect the granted scope or expiry")
			}
		})
	}
}

func TestCatalogRequiresHTTPSBeforeLogin(t *testing.T) {
	login := func(context.Context, *native.Client) (native.Credentials, error) {
		t.Fatal("started login for an invalid catalog destination")
		return native.Credentials{}, nil
	}
	for _, raw := range []string{"http://catalog.example", "urn:example:catalog", "https://user@catalog.example"} {
		cfg := native.Config{Issuer: "https://issuer.example", ClientID: "reader", Resource: raw}
		if err, revokeErr := readCatalog(t.Context(), cfg, login, io.Discard); err == nil || revokeErr != nil {
			t.Errorf("invalid catalog destination %q returned read error %v, revocation error %v", raw, err, revokeErr)
		}
	}
}
