package oidc_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/oauth2"

	"github.com/zanelyn/zlynauth/internal/josetest"
	"github.com/zanelyn/zlynauth/internal/oauthhttp"
	"github.com/zanelyn/zlynauth/internal/oidc"
)

const callbackURI = "https://app.example/auth/callback"

type signInClaims struct {
	Issuer   string          `json:"iss"`
	Subject  string          `json:"sub"`
	Audience []string        `json:"aud"`
	Party    string          `json:"azp,omitempty"`
	Expiry   int64           `json:"exp"`
	Issued   int64           `json:"iat,omitempty"`
	Nonce    string          `json:"nonce"`
	Name     string          `json:"name,omitempty"`
	Picture  json.RawMessage `json:"picture,omitempty"`
}

func fixtureClaims(issuer, example string) signInClaims {
	now := time.Now()
	c := signInClaims{Issuer: issuer, Subject: "stable-id", Audience: []string{"web"}, Expiry: now.Add(time.Hour).Unix(), Issued: now.Unix(), Nonce: "nonce", Name: "signed"}
	switch example {
	case "malformed-profile":
		c.Picture = json.RawMessage(`{"unexpected":true}`)
	case "issuer":
		c.Issuer = issuer + "/else"
	case "subject":
		c.Subject = ""
	case "nonce":
		c.Nonce = "other"
	case "expired":
		c.Issued = now.Add(-time.Hour).Unix()
		c.Expiry = now.Add(-time.Minute).Unix()
	case "missing-iat":
		c.Issued = 0
	case "future-iat":
		c.Issued = now.Add(2 * time.Minute).Unix()
	case "wrong-aud":
		c.Audience = []string{"other"}
	case "missing-azp":
		c.Audience = []string{"web", "also-trusted"}
	case "wrong-azp":
		c.Party = "other"
	case "untrusted-aud":
		c.Audience = []string{"web", "untrusted"}
		c.Party = "web"
	case "trusted-aud":
		c.Audience = []string{"web", "also-trusted"}
		c.Party = "web"
	}
	return c
}

func testProvider(t *testing.T, prompts []string, keysHandler http.HandlerFunc) oidc.Config {
	t.Helper()
	const secret = "test secret:+/%"
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	otherKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	server := httptest.NewTLSServer(mux)
	t.Cleanup(server.Close)
	issuer := server.URL + "/accounts/"
	mux.HandleFunc("GET /accounts/.well-known/openid-configuration", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		metadata := struct {
			Issuer         string   `json:"issuer"`
			Authorization  string   `json:"authorization_endpoint"`
			Token          string   `json:"token_endpoint"`
			JWKS           string   `json:"jwks_uri"`
			UserInfo       string   `json:"userinfo_endpoint"`
			ResponseIssuer bool     `json:"authorization_response_iss_parameter_supported"`
			Prompts        []string `json:"prompt_values_supported,omitzero"`
			AuthMethods    []string `json:"token_endpoint_auth_methods_supported"`
			ResponseTypes  []string `json:"response_types_supported"`
			PKCE           []string `json:"code_challenge_methods_supported"`
			Algorithms     []string `json:"id_token_signing_alg_values_supported"`
		}{
			Issuer: issuer, Authorization: server.URL + "/authorize", Token: server.URL + "/token",
			JWKS: server.URL + "/keys", UserInfo: server.URL + "/profile?tenant=books%2Fstaff", ResponseIssuer: true,
			Prompts: prompts, AuthMethods: []string{"client_secret_basic", "client_secret_post"},
			ResponseTypes: []string{"code"}, PKCE: []string{"S256"}, Algorithms: []string{"RS256"},
		}
		if err := json.NewEncoder(w).Encode(metadata); err != nil {
			t.Error(err)
		}
	})
	if keysHandler == nil {
		keysHandler = func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			if err := json.NewEncoder(w).Encode(josetest.KeySet{Keys: []josetest.Key{{Key: &key.PublicKey, Use: "sig", Algorithm: "RS256"}}}); err != nil {
				t.Error(err)
			}
		}
	}
	mux.HandleFunc("GET /keys", keysHandler)
	mux.HandleFunc("POST /token", func(w http.ResponseWriter, r *http.Request) {
		if err := r.ParseForm(); err != nil {
			t.Error(err)
			return
		}
		request := r.PostForm
		code := request.Get("code")
		clientID, clientSecret, basic := r.BasicAuth()
		wantSecret := url.QueryEscape(secret)
		if code == "post" {
			if basic {
				t.Error("post client used HTTP basic")
			}
			clientID, clientSecret = request.Get("client_id"), request.Get("client_secret")
			wantSecret = secret
		} else if !basic || request.Has("client_secret") || request.Has("client_id") {
			t.Error("basic client used form credentials")
		}
		if clientID != "web" || clientSecret != wantSecret || request.Get("grant_type") != "authorization_code" || request.Get("redirect_uri") != callbackURI || request.Get("code_verifier") != "verifier" {
			t.Error("invalid token request")
		}
		switch code {
		case "body-timeout":
			w.Header().Set("Content-Type", "application/json")
			if err := http.NewResponseController(w).Flush(); err != nil {
				t.Error(err)
			}
			<-r.Context().Done()
			return
		case "temporary-code":
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusBadRequest)
			if _, err := io.WriteString(w, `{"error":"temporarily_unavailable","error_description":"private token response"}`); err != nil {
				t.Error(err)
			}
			return
		case "temporary", "denied":
			status := http.StatusBadRequest
			if code == "temporary" {
				status = http.StatusServiceUnavailable
			}
			http.Error(w, "private token response", status)
			return
		case "redirect":
			http.Redirect(w, r, "/unexpected", http.StatusTemporaryRedirect)
			return
		}
		signingKey := key
		if code == "untrusted-signature" {
			signingKey = otherKey
		}
		raw, err := josetest.EncodeClaims("RS256", signingKey, nil, fixtureClaims(issuer, code))
		if err != nil {
			t.Error(err)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		tokens := map[string]string{"id_token": raw, "access_token": code, "token_type": "Bearer"}
		switch code {
		case "valid":
			tokens["token_type"] = "bEaReR"
		case "unknown-token-type":
			tokens["token_type"] = "Unknown"
		case "missing-token-type":
			delete(tokens, "token_type")
		}
		response, err := json.Marshal(tokens)
		if err != nil {
			t.Error(err)
			return
		}
		switch code {
		case "at-limit", "over-limit":
			length := oauthhttp.MaxResponseBytes
			if code == "over-limit" {
				length++
			}
			response = append(response, strings.Repeat(" ", length-len(response))...)
		case "created":
			w.WriteHeader(http.StatusCreated)
		}
		if _, err := w.Write(response); err != nil {
			t.Error(err)
		}
	})
	mux.HandleFunc("/unexpected", func(http.ResponseWriter, *http.Request) {
		t.Error("client followed a redirect with token request credentials")
	})
	mux.HandleFunc("GET /profile", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.RawQuery != "tenant=books%2Fstaff" {
			t.Error("UserInfo request changed the fixed query")
		}
		code, bearer := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
		if !bearer || code == "unknown-token-type" || code == "missing-token-type" {
			t.Error("UserInfo request used an unsupported token")
			return
		}
		if strings.HasPrefix(code, "signed-info") {
			claims := struct {
				Issuer   string `json:"iss"`
				Audience string `json:"aud"`
				Subject  string `json:"sub"`
				Name     string `json:"name"`
			}{issuer, "web", "stable-id", "signed info"}
			signingKey := key
			switch code {
			case "signed-info-signature":
				signingKey = otherKey
			case "signed-info-issuer":
				claims.Issuer += "other"
			case "signed-info-audience":
				claims.Audience = "other"
			}
			raw, err := josetest.EncodeClaims("RS256", signingKey, nil, claims)
			if err != nil {
				t.Error(err)
				return
			}
			w.Header().Set("Content-Type", "application/jwt")
			if _, err := w.Write([]byte(raw)); err != nil {
				t.Error(err)
			}
			return
		}
		sub := "stable-id"
		if r.Header.Get("Authorization") == "Bearer different-userinfo" {
			sub = "different"
		}
		w.Header().Set("Content-Type", "application/json")
		if err := json.NewEncoder(w).Encode(map[string]string{"sub": sub, "name": "userinfo", "email": "who@example.org"}); err != nil {
			t.Error(err)
		}
	})
	return oidc.Config{HTTPClient: server.Client(), Issuer: issuer, ClientID: "web", ClientSecret: secret, RedirectURI: callbackURI, Scopes: []string{"openid", "profile"}, TrustedAudiences: []string{"also-trusted"}}
}

func TestTrustedIssuerExchange(t *testing.T) {
	t.Parallel()
	cfg := testProvider(t, nil, nil)
	ctx := t.Context()
	discoveryCtx, cancelDiscovery := context.WithCancel(ctx)
	c, err := oidc.New(discoveryCtx, cfg)
	cancelDiscovery()
	if err != nil {
		t.Fatal(err)
	}
	if !c.RequiresResponseIssuer() || !c.CanRequestAccountSelection() {
		t.Fatal("incorrect discovery handling for response issuer or omitted prompt metadata")
	}
	challenge := oauth2.S256ChallengeFromVerifier("verifier")
	location, err := url.Parse(c.AuthURL("state", "nonce", "verifier", false))
	if err != nil {
		t.Fatal(err)
	}
	q := location.Query()
	if location.Path != "/authorize" || q.Has("prompt") || q.Get("scope") != "openid profile" || q.Get("code_challenge_method") != "S256" || q.Get("code_challenge") != challenge || q.Get("state") != "state" || q.Get("nonce") != "nonce" || q.Get("redirect_uri") != callbackURI || q.Get("response_type") != "code" {
		t.Fatal("incorrect authorization request")
	}
	selection, err := url.Parse(c.AuthURL("state", "nonce", "verifier", true))
	if err != nil {
		t.Fatal(err)
	}
	q.Set("prompt", "select_account")
	if selection.Path != location.Path || selection.Query().Encode() != q.Encode() {
		t.Fatal("account selection must change only the prompt")
	}
	for _, example := range []string{"valid", "different-userinfo", "trusted-aud", "issuer", "subject", "nonce", "expired", "missing-iat", "future-iat", "wrong-aud", "missing-azp", "wrong-azp", "untrusted-aud", "untrusted-signature"} {
		t.Run(example, func(t *testing.T) {
			id, err := c.Exchange(ctx, example, "verifier", "nonce")
			switch example {
			case "valid", "trusted-aud":
				if err != nil || id.Issuer != cfg.Issuer || id.Subject != "stable-id" || id.Name != "userinfo" || id.Email != "who@example.org" {
					t.Fatalf("profile = %+v, %v", id, err)
				}
			case "different-userinfo":
				if err != nil || id.Name != "signed" || id.Email != "" {
					t.Fatalf("mismatched optional profile = %+v, %v", id, err)
				}
			default:
				if !errors.Is(err, oidc.ErrInvalidResponse) {
					t.Fatalf("untrusted token result = %v", err)
				}
			}
		})
	}
	if id, err := c.Exchange(ctx, "signed-info", "verifier", "nonce"); err != nil || id.Name != "signed" {
		t.Fatal("JSON UserInfo registration accepted a signed response", err)
	}
	cfg.UserInfoSigningAlgorithm = "RS256"
	signedInfo, err := oidc.New(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct{ code, want string }{
		{"signed-info", "signed info"}, {"signed-info-signature", "signed"},
		{"signed-info-issuer", "signed"}, {"signed-info-audience", "signed"},
		{"valid", "signed"},
	} {
		id, err := signedInfo.Exchange(ctx, tc.code, "verifier", "nonce")
		if err != nil || id.Name != tc.want {
			t.Fatalf("%s: profile name %q, error %v", tc.code, id.Name, err)
		}
	}
	if _, err := c.Exchange(ctx, "at-limit", "verifier", "nonce"); err != nil {
		t.Fatalf("token response at the exact size limit: %v", err)
	}
	for _, tc := range []struct {
		code    string
		invalid bool
	}{
		{"denied", false}, {"temporary", false}, {"temporary-code", false},
		{"redirect", false}, {"created", false}, {"over-limit", false}, {"unknown-token-type", true}, {"missing-token-type", true},
	} {
		t.Run(tc.code, func(t *testing.T) {
			_, err := c.Exchange(ctx, tc.code, "verifier", "nonce")
			if err == nil || strings.Contains(err.Error(), "private token response") ||
				errors.Is(err, oidc.ErrInvalidResponse) != tc.invalid {
				t.Fatalf("wrong token endpoint error for %s: %v", tc.code, err)
			}
		})
	}
	cfg.Scopes = []string{"openid"}
	onlyIDToken, err := oidc.New(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	if id, err := onlyIDToken.Exchange(ctx, "malformed-profile", "verifier", "nonce"); err != nil || id.Subject != "stable-id" || id.Name != "signed" || id.Picture != "" {
		t.Fatalf("malformed optional display claim = %+v, %v", id, err)
	}
	cfg.AuthMethod = "client_secret_post"
	cfg.Scopes = nil
	post, err := oidc.New(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	if id, err := post.Exchange(ctx, "post", "verifier", "nonce"); err != nil || id.Name != "signed" {
		t.Fatalf("openid-only POST registration = %+v, %v", id, err)
	}
	cfg.Issuer = strings.TrimSuffix(cfg.Issuer, "/")
	if _, err := oidc.New(ctx, cfg); err == nil {
		t.Fatal("non-identical discovery issuer accepted")
	}
	cfg.Issuer = strings.Replace(cfg.Issuer, "https://", "http://", 1)
	if _, err := oidc.New(ctx, cfg); err == nil {
		t.Fatal("unencrypted issuer accepted")
	}
}

func TestExchangePreservesResponseBodyTimeout(t *testing.T) {
	t.Parallel()
	cfg := testProvider(t, nil, nil)
	cfg.HTTPClient.Timeout = time.Second
	p, err := oidc.New(t.Context(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := p.Exchange(t.Context(), "body-timeout", "verifier", "nonce"); !errors.Is(err, context.DeadlineExceeded) || !errors.Is(err, oidc.ErrProviderUnavailable) {
		t.Fatalf("token response body timeout: %v", err)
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

func TestExchangePreservesCancellationDuringBodyClose(t *testing.T) {
	t.Parallel()
	cfg := discoveryConfig(t, nil)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	next := cfg.HTTPClient.Transport
	cfg.HTTPClient.Transport = providerRoundTrip(func(req *http.Request) (*http.Response, error) {
		if req.URL.Path == "/.well-known/openid-configuration" {
			return next.RoundTrip(req)
		}
		return &http.Response{
			StatusCode: http.StatusServiceUnavailable,
			Header:     http.Header{"Content-Type": {"text/plain"}},
			Body:       cancelOnCloseBody{Reader: strings.NewReader(""), cancel: cancel},
			Request:    req,
		}, nil
	})
	p, err := oidc.New(t.Context(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := p.Exchange(ctx, "code", "verifier", "nonce"); !errors.Is(err, context.Canceled) || errors.Is(err, oidc.ErrProviderUnavailable) {
		t.Fatalf("token exchange returned %v after cancellation during Body.Close", err)
	}
}

func TestAccountSelectionMetadata(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name    string
		prompts []string
		want    bool
	}{
		{"account choice advertised", []string{"login", "select_account"}, true},
		{"only reauthentication advertised", []string{"none", "login", "consent"}, false},
		{"no prompts advertised", []string{}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			c, err := oidc.New(t.Context(), testProvider(t, tc.prompts, nil))
			if err != nil {
				t.Fatal(err)
			}
			if c.CanRequestAccountSelection() != tc.want {
				t.Fatal("incorrect account selection capability")
			}
		})
	}
}

func TestStoredLogoutHintRegistration(t *testing.T) {
	t.Parallel()
	cfg := discoveryConfig(t, nil)
	var requests atomic.Int32
	next := cfg.HTTPClient.Transport
	cfg.HTTPClient.Transport = providerRoundTrip(func(req *http.Request) (*http.Response, error) {
		requests.Add(1)
		return next.RoundTrip(req)
	})
	p, err := oidc.New(t.Context(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	requests.Store(0)
	// Trusted sessions can carry expired tokens signed before a key or algorithm rotation.
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	for _, example := range []string{"expired", "issuer", "wrong-aud", "missing-azp", "wrong-azp", "untrusted-aud"} {
		raw := josetest.SignClaims(t, "RS256", key, nil, fixtureClaims(cfg.Issuer, example))
		if p.MatchesLogoutHint(raw) != (example == "expired") {
			t.Errorf("incorrect logout hint binding for %s", example)
		}
	}
	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	raw := josetest.SignClaims(t, "ES256", ecKey, nil, fixtureClaims(cfg.Issuer, "expired"))
	if !p.MatchesLogoutHint(raw) {
		t.Error("stored hint with an older signing algorithm was rejected")
	}
	short := raw[:strings.LastIndexByte(raw, '.')+1] + "AA"
	if p.MatchesLogoutHint(short) {
		t.Error("stored hint with a short signature was accepted")
	}
	if got := requests.Load(); got != 0 {
		t.Errorf("logout hint validation made %d requests, want 0", got)
	}
}
