package resource_test

import (
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"github.com/zanelyn/zlynauth"
	"github.com/zanelyn/zlynauth/internal/josetest"
	"github.com/zanelyn/zlynauth/resource"
)

func resourceIssuer(t *testing.T) (*http.ServeMux, resource.IssuerConfig) {
	t.Helper()
	mux := http.NewServeMux()
	server := httptest.NewTLSServer(mux)
	t.Cleanup(server.Close)
	issuer := server.URL + "/accounts"
	mux.HandleFunc("GET /.well-known/oauth-authorization-server/accounts", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if err := json.NewEncoder(w).Encode(map[string]string{"issuer": issuer, "introspection_endpoint": server.URL + "/inspect", "jwks_uri": server.URL + "/keys"}); err != nil {
			t.Error(err)
		}
	})
	return mux, resource.IssuerConfig{Issuer: issuer, HTTPClient: server.Client()}
}

func makeVerifier(t *testing.T, issuer resource.IssuerConfig, cfg resource.Config, mode string) (*resource.Verifier, error) {
	t.Helper()
	issuer.Mode = mode
	i, err := resource.Discover(t.Context(), issuer)
	if err != nil {
		return nil, err
	}
	return i.Verifier(cfg)
}

type fixtureAccessClaims struct {
	Issuer       string            `json:"iss,omitempty"`
	Subject      string            `json:"sub,omitempty"`
	Audience     any               `json:"aud,omitempty"`
	ID           string            `json:"jti,omitempty"`
	Expiry       int64             `json:"exp,omitempty"`
	IssuedAt     int64             `json:"iat,omitempty"`
	NotBefore    int64             `json:"nbf,omitempty"`
	ClientID     string            `json:"client_id,omitempty"`
	Scope        any               `json:"scope,omitempty"`
	GrantType    string            `json:"grant_type,omitempty"`
	TokenUse     string            `json:"token_use,omitempty"`
	Confirmation map[string]string `json:"cnf,omitempty"`
}

var invalidScopeClaims = map[string]any{
	"empty-scope": "", "null-scope": json.RawMessage("null"), "array-scope": []string{"catalog:read"},
	"extra-separator": "catalog:read  inventory:view", "leading-space": " catalog:read", "trailing-space": "catalog:read ",
	"tab-in-scope": "catalog:read\tinventory:view", "quote-in-scope": `catalog:"read`, "non-ASCII-scope": "catalog:é",
}

func signAccess(t *testing.T, key *rsa.PrivateKey, typ string, claims fixtureAccessClaims) string {
	t.Helper()
	return josetest.SignClaims(t, "RS256", key, map[string]any{"typ": typ}, claims)
}

func TestJWTAccessProfileAndKeyRotation(t *testing.T) {
	t.Parallel()
	mux, cfg := resourceIssuer(t)
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	var published atomic.Pointer[rsa.PublicKey]
	published.Store(&key.PublicKey)
	mux.HandleFunc("GET /keys", func(w http.ResponseWriter, _ *http.Request) {
		k := published.Load()
		if k == nil {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		if err := json.NewEncoder(w).Encode(josetest.KeySet{Keys: []josetest.Key{{Key: k, Use: "sig", Algorithm: "RS256"}}}); err != nil {
			t.Error(err)
		}
	})
	v, err := makeVerifier(t, cfg, resource.Config{Audience: "catalog"}, resource.JWKS)
	if err != nil {
		t.Fatal(err)
	}
	base := fixtureAccessClaims{Issuer: cfg.Issuer, Subject: "person", ID: "token-id", Audience: []string{"other", "catalog"},
		Expiry: time.Now().Add(time.Hour).Unix(), IssuedAt: time.Now().Unix(), ClientID: "native", Scope: "catalog:read inventory:view"}
	token := signAccess(t, key, "Application/AT+JWT", base)
	if grant, err := v.VerifyAccessToken(t.Context(), token); err != nil || grant.Subject != "person" || grant.Issuer != cfg.Issuer || grant.ClientID != "native" || !grant.Expiry.Equal(time.Unix(base.Expiry, 0)) || !slices.Equal(grant.Audience, []string{"other", "catalog"}) || !slices.Equal(grant.Scopes, []string{"catalog:read", "inventory:view"}) || grant.HasScope("catalog") {
		t.Fatalf("valid grant: %+v, %v", grant, err)
	}
	for _, tc := range []struct {
		use  string
		want error
	}{
		{"access", nil},
		{"access_token", nil},
		{"refresh_token", resource.ErrInvalidToken},
	} {
		claims := base
		claims.TokenUse = tc.use
		if _, err := v.VerifyAccessToken(t.Context(), signAccess(t, key, "at+jwt", claims)); !errors.Is(err, tc.want) {
			t.Errorf("token_use %q returned %v, want %v", tc.use, err, tc.want)
		}
	}
	withoutScope := base
	withoutScope.Scope = nil
	if grant, err := v.VerifyAccessToken(t.Context(), signAccess(t, key, "at+jwt", withoutScope)); err != nil || len(grant.Scopes) != 0 {
		t.Fatalf("omitted scope: %+v, %v", grant, err)
	}
	for name, scope := range invalidScopeClaims {
		claims := base
		claims.Scope = scope
		grant, err := v.VerifyAccessToken(t.Context(), signAccess(t, key, "at+jwt", claims))
		if !errors.Is(err, resource.ErrInvalidToken) || len(grant.Scopes) != 0 {
			t.Errorf("%s: scopes %q, error %v", name, grant.Scopes, err)
		}
	}
	early := base
	early.IssuedAt = time.Now().Add(time.Minute).Unix()
	early.NotBefore = early.IssuedAt
	if _, err := v.VerifyAccessToken(t.Context(), signAccess(t, key, "at+jwt", early)); err != nil {
		t.Fatalf("one minute of early clock skew: %v", err)
	}
	for _, tt := range []struct {
		name   string
		change func(*fixtureAccessClaims)
	}{
		{"issuer", func(c *fixtureAccessClaims) { c.Issuer += "/other" }},
		{"subject", func(c *fixtureAccessClaims) { c.Subject = "" }},
		{"expired", func(c *fixtureAccessClaims) { c.Expiry = time.Now().Unix() }},
		{"future nbf", func(c *fixtureAccessClaims) { c.NotBefore = time.Now().Add(65 * time.Second).Unix() }},
		{"future iat", func(c *fixtureAccessClaims) { c.IssuedAt = time.Now().Add(65 * time.Second).Unix() }},
		{"iat equals expiry", func(c *fixtureAccessClaims) {
			c.Expiry = time.Now().Add(30 * time.Second).Unix()
			c.IssuedAt = c.Expiry
		}},
		{"nbf equals expiry", func(c *fixtureAccessClaims) {
			c.Expiry = time.Now().Add(30 * time.Second).Unix()
			c.NotBefore = c.Expiry
		}},
		{"missing iat", func(c *fixtureAccessClaims) { c.IssuedAt = 0 }},
		{"missing exp", func(c *fixtureAccessClaims) { c.Expiry = 0 }},
		{"missing jti", func(c *fixtureAccessClaims) { c.ID = "" }},
		{"missing client", func(c *fixtureAccessClaims) { c.ClientID = "" }},
		{"wrong audience", func(c *fixtureAccessClaims) { c.Audience = "other" }},
		{"sender proof required", func(c *fixtureAccessClaims) { c.Confirmation = map[string]string{"jkt": "bound-key"} }},
	} {
		t.Run(tt.name, func(t *testing.T) {
			claims := base
			tt.change(&claims)
			if _, err := v.VerifyAccessToken(t.Context(), signAccess(t, key, "at+jwt", claims)); !errors.Is(err, resource.ErrInvalidToken) {
				t.Fatalf("invalid grant: %v", err)
			}
		})
	}
	for _, typ := range []string{"JWT", "logout+jwt", "Application/Logout+JWT"} {
		if _, err := v.VerifyAccessToken(t.Context(), signAccess(t, key, typ, base)); !errors.Is(err, resource.ErrInvalidToken) {
			t.Fatalf("accepted token with media type %q", typ)
		}
	}
	// A user-only issuer can allocate a subject string that also names a client.
	// The spelling of the subject does not establish the grant type.
	matching := base
	matching.Subject = base.ClientID
	if _, err := v.VerifyAccessToken(t.Context(), signAccess(t, key, "at+jwt", matching)); err != nil {
		t.Fatalf("delegated subject matching a client ID: %v", err)
	}
	machine := base
	machine.GrantType = "client_credentials"
	g, err := v.VerifyAccessToken(t.Context(), signAccess(t, key, "at+jwt", machine))
	if err != nil || !slices.Equal(g.GrantTypes, []string{"client_credentials"}) {
		t.Fatalf("verified grant type: %+v, %v", g, err)
	}
	second, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	rotated := signAccess(t, second, "at+jwt", base)
	if _, err := v.VerifyAccessToken(t.Context(), rotated); !errors.Is(err, resource.ErrInvalidToken) {
		t.Fatal("accepted unknown signing key")
	}
	published.Store(nil)
	time.Sleep(time.Second)
	if _, err := v.VerifyAccessToken(t.Context(), rotated); !errors.Is(err, resource.ErrUnavailable) {
		t.Fatal("failed to distinguish key service outage")
	}
	if _, err := v.VerifyAccessToken(t.Context(), token); err != nil {
		t.Fatalf("cached valid signature during outage: %v", err)
	}
	published.Store(&second.PublicKey)
	time.Sleep(time.Second)
	if _, err := v.VerifyAccessToken(t.Context(), rotated); err != nil {
		t.Fatalf("rotation: %v", err)
	}
	if _, err := v.VerifyAccessToken(t.Context(), token); !errors.Is(err, resource.ErrInvalidToken) {
		t.Fatal("accepted retired signing key")
	}
}

func TestAuthenticatedIntrospection(t *testing.T) {
	t.Parallel()
	mux, cfg := resourceIssuer(t)
	mux.HandleFunc("POST /inspect", func(w http.ResponseWriter, r *http.Request) {
		client, password, ok := r.BasicAuth()
		if !ok || client != "+catalog%3Areader+" || password != "+test%2Bsecret+" || r.PostFormValue("token_type_hint") != "access_token" {
			t.Error("incorrect resource authentication")
			w.WriteHeader(401)
			return
		}
		token := r.PostFormValue("token")
		type response struct {
			Active       bool              `json:"active"`
			Subject      string            `json:"sub,omitempty"`
			Audience     string            `json:"aud,omitempty"`
			Expiry       int64             `json:"exp,omitempty"`
			Scope        any               `json:"scope,omitempty"`
			TokenType    string            `json:"token_type,omitempty"`
			Issuer       *string           `json:"iss,omitempty"`
			NBF          int64             `json:"nbf,omitempty"`
			IssuedAt     int64             `json:"iat,omitempty"`
			Grant        string            `json:"gty,omitempty"`
			Confirmation map[string]string `json:"cnf,omitempty"`
		}
		out := response{Active: true, Subject: "person", Audience: "catalog", Expiry: time.Now().Add(time.Hour).Unix(), Scope: "catalog:read"}
		switch token {
		case "active":
		case "with-issuer":
			out.Issuer = &cfg.Issuer
		case "other":
			out.Audience = "other"
		case "no-audience":
			out.Audience = ""
		case "no-exp":
			out.Expiry = 0
			out.IssuedAt = time.Now().Unix()
		case "early":
			out.IssuedAt = time.Now().Add(time.Minute).Unix()
			out.NBF = out.IssuedAt
		case "early-before-expiry":
			out.Expiry = time.Now().Add(30 * time.Second).Unix()
			out.IssuedAt = out.Expiry - 1
			out.NBF = out.Expiry - 1
		case "iat-at-expiry":
			out.Expiry = time.Now().Add(30 * time.Second).Unix()
			out.IssuedAt = out.Expiry
		case "far-iat-without-exp":
			out.IssuedAt = time.Now().Add(65 * time.Second).Unix()
			out.Expiry = 0
		case "null-exp":
			w.Header().Set("Content-Type", "application/json")
			if _, err := io.WriteString(w, `{"active":true,"aud":"catalog","exp":null}`); err != nil {
				t.Error(err)
			}
			return
		case "empty-issuer":
			empty := ""
			out.Issuer = &empty
		case "wrong-issuer":
			other := cfg.Issuer + "/other"
			out.Issuer = &other
		case "expired":
			out.Expiry = time.Now().Unix()
		case "inactive":
			out.Active = false
		case "refresh":
			out.TokenType = "refresh_token"
		case "no-user":
			out.Subject = ""
		case "minimal":
			out = response{Active: true, Audience: "catalog"}
		case "machine":
			out.Grant = "client-credentials"
		case "bound":
			out.Confirmation = map[string]string{"x5t#S256": "bound-certificate"}
		case "no-scope":
			out.Scope = nil
		case "two-scopes":
			out.Scope = "catalog:read inventory:view"
		case "unavailable":
			w.WriteHeader(503)
			return
		default:
			out.Scope = invalidScopeClaims[token]
		}
		w.Header().Set("Content-Type", "application/json")
		if err := json.NewEncoder(w).Encode(out); err != nil {
			t.Error(err)
		}
	})
	v, err := makeVerifier(t, cfg, resource.Config{Audience: "catalog", ClientID: " catalog:reader ", ClientSecret: zlynauth.NewSecret(" test+secret ")}, resource.Introspection)
	if err != nil {
		t.Fatal(err)
	}
	if grant, err := v.VerifyAccessToken(t.Context(), "two-scopes"); err != nil || !slices.Equal(grant.Scopes, []string{"catalog:read", "inventory:view"}) {
		t.Fatalf("multiple scopes: %+v, %v", grant, err)
	}
	for name := range invalidScopeClaims {
		grant, err := v.VerifyAccessToken(t.Context(), name)
		if !errors.Is(err, resource.ErrUnavailable) || len(grant.Scopes) != 0 {
			t.Errorf("%s: scopes %q, error %v", name, grant.Scopes, err)
		}
	}
	for _, token := range []string{"active", "with-issuer", "no-scope", "early", "early-before-expiry", "no-exp"} {
		g, err := v.VerifyAccessToken(t.Context(), token)
		if err != nil || g.Issuer != cfg.Issuer || g.Subject != "person" || g.Expiry.IsZero() != (token == "no-exp") || g.HasScope("catalog:read") == (token == "no-scope") {
			t.Fatalf("valid %s: %+v, %v", token, g, err)
		}
	}
	for _, token := range []string{"minimal", "no-user"} {
		g, err := v.VerifyAccessToken(t.Context(), token)
		if err != nil || g.Subject != "" || !slices.Equal(g.Audience, []string{"catalog"}) || g.Expiry.IsZero() != (token == "minimal") {
			t.Fatalf("valid %s: %+v, %v", token, g, err)
		}
	}
	for _, token := range []string{"other", "no-audience", "expired", "wrong-issuer", "empty-issuer", "far-iat-without-exp", "iat-at-expiry", "inactive", "refresh", "bound"} {
		if _, err := v.VerifyAccessToken(t.Context(), token); !errors.Is(err, resource.ErrInvalidToken) {
			t.Errorf("accepted %s: %v", token, err)
		}
	}
	machine, err := v.VerifyAccessToken(t.Context(), "machine")
	if err != nil || !slices.Equal(machine.GrantTypes, []string{"client-credentials"}) {
		t.Fatalf("verified issuer grant hint: %v", err)
	}
	if _, err := v.VerifyAccessToken(t.Context(), "unavailable"); !errors.Is(err, resource.ErrUnavailable) {
		t.Fatal("introspection outage")
	}
	if _, err := v.VerifyAccessToken(t.Context(), "null-exp"); !errors.Is(err, resource.ErrUnavailable) {
		t.Fatalf("malformed introspection response returned %v", err)
	}
}

func TestIntrospectionResponseTypes(t *testing.T) {
	t.Parallel()
	mux, cfg := resourceIssuer(t)
	cfg.HTTPClient = &http.Client{Transport: issuerTransport{mux}}
	var field string
	mux.HandleFunc("POST /inspect", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, err := io.WriteString(w, `{"active":true,"aud":"catalog",`+field+`}`)
		if err != nil {
			t.Error(err)
		}
	})
	v, err := makeVerifier(t, cfg, resource.Config{
		Audience: "catalog", ClientID: "catalog", ClientSecret: zlynauth.NewSecret("fixture"),
	}, resource.Introspection)
	if err != nil {
		t.Fatal(err)
	}
	for _, field = range []string{
		`"token_type":null`, `"token_type":1`, `"iss":null`, `"iss":[]`, `"sub":null`, `"client_id":null`, `"cnf":null`,
		`"exp":253402300800`, `"exp":"1900000000"`, `"iat":1.5`, `"nbf":1e2`,
	} {
		if _, err := v.VerifyAccessToken(t.Context(), "opaque"); !errors.Is(err, resource.ErrUnavailable) {
			t.Errorf("%s returned %v", field, err)
		}
	}
	for _, field = range []string{`"token_type":"refresh_token"`, `"iss":"https://other.example"`, `"exp":0`} {
		if _, err := v.VerifyAccessToken(t.Context(), "opaque"); !errors.Is(err, resource.ErrInvalidToken) {
			t.Errorf("%s returned %v", field, err)
		}
	}
	for _, tc := range []struct {
		use  string
		want error
	}{
		{"access", nil},
		{"access_token", nil},
		{"refresh_token", resource.ErrInvalidToken},
	} {
		field = `"token_type":"Bearer","token_use":"` + tc.use + `"`
		if _, err := v.VerifyAccessToken(t.Context(), "opaque"); !errors.Is(err, tc.want) {
			t.Errorf("token_use %q returned %v, want %v", tc.use, err, tc.want)
		}
	}
	field = `"iat":-62135596800,"exp":253402300799`
	if _, err := v.VerifyAccessToken(t.Context(), "opaque"); err != nil {
		t.Errorf("valid integer dates: %v", err)
	}
}
