package oidc_test

import (
	"context"
	"encoding/json"
	"errors"
	"maps"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/zanelyn/zlynauth"
	"github.com/zanelyn/zlynauth/internal/oidc"
)

func TestDiscoveryRejectsUnsupportedRegistration(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct{ field, value string }{
		{"authorization_endpoint", `"http://issuer.example/authorize"`},
		{"authorization_endpoint", `"https://issuer.example/authorize?%73tate=fixed"`},
		{"authorization_endpoint", `"https://issuer.example/authorize?nonce=fixed"`},
		{"authorization_endpoint", `"https://issuer.example/authorize?prompt=none"`},
		{"authorization_endpoint", `"https://issuer.example/authorize?tenant=one&%72equest="`},
		{"authorization_endpoint", `"https://issuer.example/authorize?tenant=one&request_uri=fixed"`},
		{"authorization_endpoint", `"https://issuer.example/authorize?max_age=60"`},
		{"authorization_endpoint", `"https://issuer.example/authorize?%6dax%5fage"`},
		{"token_endpoint", `"http://issuer.example/token"`},
		{"token_endpoint", `"https://issuer.example/token?grant_type=refresh_token"`},
		{"jwks_uri", `"https://user@issuer.example/keys"`},
		{"userinfo_endpoint", `null`},
		{"userinfo_endpoint", `""`},
		{"userinfo_endpoint", `"http://issuer.example/profile"`},
		{"userinfo_endpoint", `"https://issuer.example/profile#fragment"`},
		{"userinfo_endpoint", `"https://issuer.example/profile?access_token=fixed"`},
		{"userinfo_endpoint", `"https://issuer.example/profile?%61ccess%5ftoken"`},
		{"userinfo_endpoint", `"https://issuer.example/profile?tenant=%"`},
		{"end_session_endpoint", `null`},
		{"end_session_endpoint", `""`},
		{"end_session_endpoint", `"http://issuer.example/logout"`},
		{"end_session_endpoint", `"https://user@issuer.example/logout"`},
		{"end_session_endpoint", `"https://issuer.example/logout#"`},
		{"end_session_endpoint", `"https://issuer.example/logout?tenant=%"`},
		{"end_session_endpoint", `"https://issuer.example/logout?x=one;two"`},
		{"end_session_endpoint", `"https://issuer.example/logout?%73tate"`},
		{"end_session_endpoint", `"https://issuer.example/logout?id_token_hint"`},
		{"end_session_endpoint", `"https://issuer.example/logout?client_id=foreign"`},
		{"end_session_endpoint", `"https://issuer.example/logout?post_logout_redirect_uri=foreign"`},
		{"end_session_endpoint", `"https://issuer.example/logout?logout_hint=foreign"`},
		{"end_session_endpoint", `"https://issuer.example/logout?ui_locales=foreign"`},
		{"end_session_endpoint", `"https://issuer.example/log out"`},
		{"token_endpoint_auth_methods_supported", `["none"]`},
		{"token_endpoint_auth_methods_supported", `null`},
		{"response_types_supported", `["id_token","code id_token"]`},
		{"response_types_supported", `null`},
		{"response_types_supported", `[]`},
		{"response_modes_supported", `["form_post","fragment"]`},
		{"grant_types_supported", `["refresh_token"]`},
		{"id_token_signing_alg_values_supported", `["none"]`},
	} {
		t.Run(tc.field, func(t *testing.T) {
			t.Parallel()
			cfg := discoveryConfig(t, map[string]json.RawMessage{tc.field: json.RawMessage(tc.value)})
			if _, err := oidc.New(t.Context(), cfg); err == nil {
				t.Fatal("accepted incompatible discovery metadata")
			}
		})
	}
}

func TestAuthorizationEndpointPreservesFixedQuery(t *testing.T) {
	cfg := discoveryConfig(t, map[string]json.RawMessage{
		"authorization_endpoint": json.RawMessage(`"https://issuer.example/login?tenant=books%2Fstaff"`),
		"token_endpoint":         json.RawMessage(`"https://issuer.example/token?tenant=books%2Fstaff"`),
	})
	p, err := oidc.New(t.Context(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	location, err := url.Parse(p.AuthURL("state", "nonce", "verifier", false))
	if err != nil || location.Query().Get("tenant") != "books/staff" || location.Query().Get("state") != "state" {
		t.Fatalf("authorization URL lost fixed or protocol parameters: %v", err)
	}
}

func discoveryConfig(t *testing.T, fields map[string]json.RawMessage) oidc.Config {
	t.Helper()
	mux := http.NewServeMux()
	server := httptest.NewTLSServer(mux)
	t.Cleanup(server.Close)
	issuer, err := json.Marshal(server.URL)
	if err != nil {
		t.Fatal(err)
	}
	endpoint := json.RawMessage(`"https://issuer.example/endpoint"`)
	metadata := map[string]json.RawMessage{
		"issuer": issuer, "authorization_endpoint": endpoint, "token_endpoint": endpoint, "jwks_uri": endpoint,
		"response_types_supported":              json.RawMessage(`["code"]`),
		"code_challenge_methods_supported":      json.RawMessage(`["S256"]`),
		"id_token_signing_alg_values_supported": json.RawMessage(`["RS256"]`),
	}
	maps.Copy(metadata, fields)
	maps.DeleteFunc(metadata, func(_ string, raw json.RawMessage) bool { return raw == nil })
	mux.HandleFunc("GET /.well-known/openid-configuration", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if err := json.NewEncoder(w).Encode(metadata); err != nil {
			t.Error(err)
		}
	})
	return oidc.Config{HTTPClient: server.Client(), Issuer: server.URL, ClientID: "web", ClientSecret: "secret", RedirectURI: callbackURI}
}

func TestRegisteredSigningAlgorithms(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name             string
		id, info         zlynauth.SigningAlgorithm
		idAlgs, infoAlgs json.RawMessage
		want             bool
	}{
		{"missing", "", "", nil, nil, false},
		{"null", "", "", json.RawMessage("null"), nil, false},
		{"empty", "", "", json.RawMessage("[]"), nil, false},
		{"default", "", "", json.RawMessage(`["RS256"]`), nil, true},
		{"only ES256", zlynauth.ES256, "", json.RawMessage(`["ES256"]`), nil, true},
		{"wrong ID alg", zlynauth.ES256, "", json.RawMessage(`["RS256"]`), nil, false},
		{"optional signed info", zlynauth.ES256, zlynauth.PS256, json.RawMessage(`["ES256"]`), nil, true},
		{"advertised signed info", "", zlynauth.PS256, json.RawMessage(`["RS256"]`), json.RawMessage(`["PS256"]`), true},
		{"wrong signed info", "", zlynauth.PS256, json.RawMessage(`["RS256"]`), json.RawMessage(`["RS256"]`), false},
		{"null signed info", "", zlynauth.PS256, json.RawMessage(`["RS256"]`), json.RawMessage(`null`), false},
		{"malformed list member", "", "", json.RawMessage(`["RS256",null]`), nil, false},
		{"unsupported ID alg", "HS256", "", json.RawMessage(`["HS256"]`), nil, false},
		{"unsupported info alg", "", "none", json.RawMessage(`["RS256"]`), nil, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := discoveryConfig(t, map[string]json.RawMessage{
				"id_token_signing_alg_values_supported": tc.idAlgs, "userinfo_signing_alg_values_supported": tc.infoAlgs,
			})
			cfg.IDTokenSigningAlgorithm, cfg.UserInfoSigningAlgorithm = tc.id, tc.info
			_, err := oidc.New(t.Context(), cfg)
			if (err == nil) != tc.want {
				t.Fatalf("registration error = %v, want success %v", err, tc.want)
			}
		})
	}
}

func TestDiscoveryLimitsResponseBody(t *testing.T) {
	t.Parallel()
	value := json.RawMessage(`"` + strings.Repeat("a", 1<<20) + `"`)
	cfg := discoveryConfig(t, map[string]json.RawMessage{"large_extension": value})
	if _, err := oidc.New(t.Context(), cfg); err == nil {
		t.Fatal("accepted oversized discovery document")
	}
}

func TestDiscoveryRequiresResponseTypes(t *testing.T) {
	cfg := discoveryConfig(t, map[string]json.RawMessage{"response_types_supported": nil})
	if _, err := oidc.New(t.Context(), cfg); err == nil {
		t.Fatal("accepted missing response_types_supported")
	}
}

func TestDiscoveryDefaultAuthMethod(t *testing.T) {
	t.Parallel()
	cfg := discoveryConfig(t, map[string]json.RawMessage{
		"userinfo_endpoint": json.RawMessage(`"https://issuer.example/userinfo"`),
	})
	if _, err := oidc.New(t.Context(), cfg); err != nil {
		t.Fatalf("default Basic registration = %v", err)
	}
	cfg.AuthMethod = "client_secret_post"
	if _, err := oidc.New(t.Context(), cfg); err == nil {
		t.Fatal("accepted client_secret_post with omitted auth methods")
	}
}

func TestDiscoveryDefaultResponseModeAndGrantType(t *testing.T) {
	cfg := discoveryConfig(t, nil)
	p, err := oidc.New(t.Context(), cfg)
	if err != nil {
		t.Fatalf("discovery with omitted response modes and grant types: %v", err)
	}
	if !p.CanRequestAccountSelection() {
		t.Fatal("omitted prompts disabled account selection")
	}
}

func TestDiscoveryRequiresS256(t *testing.T) {
	for _, tc := range []struct {
		name  string
		value json.RawMessage
		valid bool
	}{
		{"omitted", nil, false},
		{"plain only", json.RawMessage(`["plain"]`), false},
		{"S256", json.RawMessage(`["S256"]`), true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := discoveryConfig(t, map[string]json.RawMessage{"code_challenge_methods_supported": tc.value})
			p, err := oidc.New(t.Context(), cfg)
			if (err == nil) != tc.valid {
				t.Fatalf("discovery error %v, want success %v", err, tc.valid)
			}
			if tc.valid {
				location, err := url.Parse(p.AuthURL("state", "nonce", "verifier", false))
				if err != nil || location.Query().Get("code_challenge_method") != "S256" {
					t.Fatalf("authorization URL did not use S256: %v", err)
				}
			}
		})
	}
}

func TestDiscoveryRejectsMalformedCapabilityLists(t *testing.T) {
	for _, field := range []string{
		"token_endpoint_auth_methods_supported", "response_types_supported", "response_modes_supported",
		"grant_types_supported", "code_challenge_methods_supported",
	} {
		for _, value := range []string{
			`null`, `[]`, `"S256"`, `["client_secret_basic","code","query","authorization_code","S256",42]`,
			`["client_secret_basic","code","query","authorization_code","S256",null]`,
		} {
			t.Run(field+"/"+value, func(t *testing.T) {
				cfg := discoveryConfig(t, map[string]json.RawMessage{field: json.RawMessage(value)})
				if _, err := oidc.New(t.Context(), cfg); err == nil {
					t.Fatal("accepted malformed capability list")
				}
			})
		}
	}
	cfg := discoveryConfig(t, map[string]json.RawMessage{"prompt_values_supported": json.RawMessage(`null`)})
	if _, err := oidc.New(t.Context(), cfg); err == nil {
		t.Fatal("accepted null prompt values")
	}
}

func TestJWKSUnavailableDuringFirstExchange(t *testing.T) {
	t.Parallel()
	var keysRequested atomic.Bool
	cfg := testProvider(t, nil, func(w http.ResponseWriter, _ *http.Request) {
		keysRequested.Store(true)
		http.Error(w, "private JWKS response", http.StatusServiceUnavailable)
	})
	p, err := oidc.New(t.Context(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	_, err = p.Exchange(t.Context(), "valid", "verifier", "nonce")
	if !keysRequested.Load() || err == nil || errors.Is(err, oidc.ErrInvalidResponse) || strings.Contains(err.Error(), "private JWKS response") {
		t.Fatalf("signing key service failure = %v", err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	_, err = p.Exchange(ctx, "valid", "verifier", "nonce")
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled exchange = %v", err)
	}
}
