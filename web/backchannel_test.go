package web_test

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"maps"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/zanelyn/zlynauth"
	"github.com/zanelyn/zlynauth/internal/josetest"
	"github.com/zanelyn/zlynauth/web"
)

const (
	logoutSupported  = "backchannel_logout_supported"
	sessionSupported = "backchannel_logout_session_supported"
	logoutEventURI   = "http://schemas.openid.net/event/backchannel-logout"
)

func logoutIssuer(t *testing.T) *callbackIssuer {
	t.Helper()
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return &callbackIssuer{t: t, alg: zlynauth.Ed25519, key: key, logoutMetadata: map[string]any{logoutSupported: true, sessionSupported: true}}
}

func logoutClaims(now time.Time) map[string]any {
	return map[string]any{
		"iss": fixtureIssuer, "aud": "client", "sid": "private sid", "sub": "private-sub", "jti": "private-jti",
		"iat": now.Add(-time.Hour).Unix(), "exp": now.Add(time.Hour).Unix(), "events": map[string]any{logoutEventURI: map[string]any{}},
	}
}

func TestBackChannelLogoutDiscovery(t *testing.T) {
	s := logoutIssuer(t)
	for _, tc := range []struct {
		name                          string
		metadata                      map[string]any
		supported, session, malformed bool
	}{
		{"omitted", nil, false, false, false},
		{"false", map[string]any{logoutSupported: false}, false, false, false},
		{"session flag alone", map[string]any{sessionSupported: true}, false, false, false},
		{"logout only", map[string]any{logoutSupported: true}, true, false, false},
		{"without sessions", map[string]any{logoutSupported: true, sessionSupported: false}, true, false, false},
		{"sessions", map[string]any{logoutSupported: true, sessionSupported: true}, true, true, false},
		{"null logout", map[string]any{logoutSupported: nil}, false, false, true},
		{"string session", map[string]any{sessionSupported: "true"}, false, false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s.logoutMetadata = tc.metadata
			cfg := s.config()
			for _, required := range []bool{false, true} {
				cfg.RequireBackChannelLogoutSessionID = required
				client, err := web.New(t.Context(), cfg)
				if tc.malformed || required && !tc.session {
					if err == nil || client != nil {
						t.Fatal("invalid or unsupported registration accepted")
					}
					if !tc.malformed && !errors.Is(err, web.ErrBackChannelLogoutUnavailable) {
						t.Fatal("missing capability returned wrong category", err)
					}
					continue
				}
				if err != nil || client.SupportsBackChannelLogout() != tc.supported {
					t.Fatal("wrong discovered capability", err)
				}
				if !tc.supported {
					s.offline = true
					got, err := client.VerifyLogoutToken(t.Context(), "private input")
					s.offline = false
					if !errors.Is(err, web.ErrBackChannelLogoutUnavailable) || got != (web.LogoutEvent{}) {
						t.Fatal("wrong unavailable result", err)
					}
				}
			}
		})
	}
}

func TestBackChannelSessionIDAtLogin(t *testing.T) {
	s := logoutIssuer(t)
	s.profileClaims = map[string]any{"sid": "private-userinfo-sid"}
	for _, required := range []bool{false, true} {
		cfg := s.config()
		cfg.RequireBackChannelLogoutSessionID = required
		client, err := web.New(t.Context(), cfg)
		if err != nil {
			t.Fatal(err)
		}
		for _, tc := range []struct {
			claims map[string]any
			want   string
		}{
			{nil, ""}, {map[string]any{"sid": nil}, ""}, {map[string]any{"sid": 42}, ""}, {map[string]any{"sid": ""}, ""},
			{map[string]any{"sid": "x\ny"}, ""}, {map[string]any{"sid": "é"}, ""},
			{map[string]any{"sid": " "}, " "}, {map[string]any{"sid": " ~ "}, " ~ "},
			{map[string]any{"sid": strings.Repeat("s", 256)}, strings.Repeat("s", 256)},
		} {
			s.claims = tc.claims
			got, err := s.signInWith(t.Context(), client)
			if required && tc.want == "" {
				if !errors.Is(err, web.ErrInvalidCallback) || !reflect.ValueOf(got).IsZero() {
					t.Fatal("invalid signed sid accepted or returned partial identity", err)
				}
			} else if err != nil || got.SessionID != tc.want || got.Identity.Name != "UserInfo" {
				t.Fatal("callback did not preserve signed sid and optional profile", err)
			}
		}
	}
	checkWebRedaction(t, []any{web.CallbackResult{SessionID: "private-callback-sid"}}, "private-callback-sid")
}

func TestLogoutTokenClaims(t *testing.T) {
	s := logoutIssuer(t)
	synctest.Test(t, func(t *testing.T) {
		cfg := s.config()
		cfg.TrustedAudiences = []string{"trusted"}
		client, err := web.New(t.Context(), cfg)
		if err != nil {
			t.Fatal(err)
		}
		now := time.Now()
		base := logoutClaims(now)
		for _, tc := range []struct {
			name, omit string
			claims     map[string]any
			valid      bool
		}{
			{"both identifiers", "", nil, true},
			{"subject only", "sid", nil, true},
			{"session only", "sub", nil, true},
			{"extended event", "", map[string]any{"events": map[string]any{logoutEventURI: map[string]any{"custom": true}, "other": []string{"extra"}}}, true},
			{"multi-audience without azp", "", map[string]any{"aud": []string{"trusted", "client"}}, true},
			{"multi-audience with azp", "", map[string]any{"aud": []string{"trusted", "client"}, "azp": "client"}, true},
			{"sid spaces", "", map[string]any{"sid": "  "}, true},
			{"long sid", "", map[string]any{"sid": strings.Repeat("~", 256)}, true},
			{"historical iat", "", map[string]any{"iat": int64(0)}, true},
			{"future tolerance", "", map[string]any{"iat": now.Add(time.Minute).Unix(), "nbf": now.Add(time.Minute).Unix()}, true},
			{"issuer mismatch", "", map[string]any{"iss": fixtureIssuer + "/"}, false},
			{"wrong client", "", map[string]any{"aud": "trusted"}, false},
			{"untrusted audience", "", map[string]any{"aud": []string{"client", "other"}, "azp": "client"}, false},
			{"wrong azp", "", map[string]any{"azp": "other"}, false},
			{"null azp", "", map[string]any{"azp": nil}, false},
			{"missing events", "events", nil, false},
			{"events array", "", map[string]any{"events": []string{logoutEventURI}}, false},
			{"wrong event key", "", map[string]any{"events": map[string]any{logoutEventURI + "/": map[string]any{}}}, false},
			{"event null", "", map[string]any{"events": map[string]any{logoutEventURI: nil}}, false},
			{"event string", "", map[string]any{"events": map[string]any{logoutEventURI: ""}}, false},
			{"nonce null", "", map[string]any{"nonce": nil}, false},
			{"nonce empty", "", map[string]any{"nonce": ""}, false},
			{"missing jti", "jti", nil, false},
			{"empty jti", "", map[string]any{"jti": ""}, false},
			{"numeric jti", "", map[string]any{"jti": 123}, false},
			{"missing iat", "iat", nil, false},
			{"missing exp", "exp", nil, false},
			{"null iat", "", map[string]any{"iat": nil}, false},
			{"quoted exp", "", map[string]any{"exp": "100"}, false},
			{"null nbf", "", map[string]any{"nbf": nil}, false},
			{"expired now", "", map[string]any{"exp": now.Unix()}, false},
			{"future iat", "", map[string]any{"iat": now.Add(time.Minute + time.Second).Unix()}, false},
			{"future nbf", "", map[string]any{"nbf": now.Add(time.Minute + time.Second).Unix()}, false},
			{"iat equals exp", "", map[string]any{"iat": now.Add(time.Second).Unix(), "exp": now.Add(time.Second).Unix()}, false},
			{"nbf equals exp", "", map[string]any{"nbf": now.Add(time.Second).Unix(), "exp": now.Add(time.Second).Unix()}, false},
			{"empty sub with sid", "", map[string]any{"sub": ""}, false},
			{"space in sub with sid", "", map[string]any{"sub": "a b"}, false},
			{"long sub with sid", "", map[string]any{"sub": strings.Repeat("A", 256)}, false},
			{"null sub with sid", "", map[string]any{"sub": nil}, false},
			{"empty sid with sub", "", map[string]any{"sid": ""}, false},
			{"del sid with sub", "", map[string]any{"sid": "\x7f"}, false},
			{"unicode sid with sub", "", map[string]any{"sid": "é"}, false},
			{"null sid with sub", "", map[string]any{"sid": nil}, false},
		} {
			claims := maps.Clone(base)
			delete(claims, tc.omit)
			maps.Copy(claims, tc.claims)
			got, err := client.VerifyLogoutToken(t.Context(), s.sign(claims, "logout"))
			if !tc.valid {
				if !errors.Is(err, web.ErrInvalidLogoutToken) || got != (web.LogoutEvent{}) {
					t.Errorf("%s: wrong rejection: %v", tc.name, err)
				}
				continue
			}
			if tc.omit != "" {
				claims[tc.omit] = ""
			}
			if err != nil || got.Issuer != fixtureIssuer || got.JWTID != "private-jti" ||
				got.Subject != claims["sub"] || got.SessionID != claims["sid"] ||
				got.IssuedAt.Unix() != claims["iat"] || got.ExpiresAt.Unix() != claims["exp"] {
				t.Errorf("%s: wrong verified event: %v", tc.name, err)
			}
		}
		delete(base, "sid")
		cfg.RequireBackChannelLogoutSessionID = true
		required, err := web.New(t.Context(), cfg)
		if err != nil {
			t.Fatal(err)
		}
		if got, err := required.VerifyLogoutToken(t.Context(), s.sign(base, "logout")); !errors.Is(err, web.ErrInvalidLogoutToken) || got != (web.LogoutEvent{}) {
			t.Fatal("session-required registration accepted sub-only event", err)
		}
		delete(base, "sub")
		if got, err := client.VerifyLogoutToken(t.Context(), s.sign(base, "logout")); !errors.Is(err, web.ErrInvalidLogoutToken) || got != (web.LogoutEvent{}) {
			t.Fatal("accepted event without a target", err)
		}
	})
}

func TestLogoutTokenSignatureAndFailureCategories(t *testing.T) {
	s := logoutIssuer(t)
	claims := logoutClaims(time.Now())
	raw := s.sign(claims, "logout")
	other := logoutIssuer(t)
	client := s.client()
	for _, token := range []string{"private invalid input", other.sign(claims, "logout"),
		josetest.SignClaims(t, "EdDSA", s.key, nil, claims),
		josetest.SignClaims(t, string(s.alg), s.key, map[string]any{"kid": "unknown"}, claims),
	} {
		got, err := client.VerifyLogoutToken(t.Context(), token)
		if !errors.Is(err, web.ErrInvalidLogoutToken) || got != (web.LogoutEvent{}) || strings.Contains(err.Error(), token) {
			t.Fatal("signature failure exposed input or returned wrong category", err)
		}
	}
	s.extraKeys = []josetest.Key{{Key: other.key.Public(), KeyID: "second"}}
	s.omitKidFor = "logout"
	client = s.client()
	if got, err := client.VerifyLogoutToken(t.Context(), s.sign(claims, "logout")); !errors.Is(err, web.ErrInvalidLogoutToken) || got != (web.LogoutEvent{}) {
		t.Fatal("accepted missing kid for multiple published keys", err)
	}
	got, err := client.VerifyLogoutToken(t.Context(), raw)
	if err != nil {
		t.Fatal(err)
	}
	checkWebRedaction(t, []any{got, &got, struct{ Event web.LogoutEvent }{got}}, raw, got.Subject, got.SessionID, got.JWTID)
	data, err := json.Marshal(got)
	if err != nil || string(data) != "{}" {
		t.Fatal("event JSON included claims", err)
	}
	s.keysStatus = http.StatusServiceUnavailable
	if got, err := s.client().VerifyLogoutToken(t.Context(), raw); !errors.Is(err, web.ErrProviderUnavailable) || got != (web.LogoutEvent{}) {
		t.Fatal("key outage returned wrong result", err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if got, err := client.VerifyLogoutToken(ctx, raw); !errors.Is(err, context.Canceled) || errors.Is(err, web.ErrProviderUnavailable) || got != (web.LogoutEvent{}) {
		t.Fatal("wrong canceled result", err)
	}
	synctest.Test(t, func(t *testing.T) {
		s.waitPath = "/keys"
		cfg := s.config()
		cfg.HTTPClient.Timeout = time.Second
		client, err := web.New(t.Context(), cfg)
		if err != nil {
			t.Fatal(err)
		}
		if got, err := client.VerifyLogoutToken(t.Context(), raw); !errors.Is(err, context.DeadlineExceeded) || !errors.Is(err, web.ErrProviderUnavailable) || got != (web.LogoutEvent{}) {
			t.Fatal("wrong key retrieval deadline result", err)
		}
	})
}

func TestLogoutTokenPurposeAtSignInAndLogoutHint(t *testing.T) {
	s := logoutIssuer(t)
	client := s.client()
	for _, tc := range []struct {
		name, typ string
		claims    map[string]any
	}{
		{"explicit logout type", "application/LoGout+Jwt", nil},
		{"implicit logout event", "", map[string]any{"events": map[string]any{logoutEventURI: map[string]any{}}}},
		{"malformed logout event", "JWT", map[string]any{"events": map[string]any{logoutEventURI: nil}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s.tokenTypeFor = map[string]string{"ID token": tc.typ}
			s.claims = tc.claims
			if got, err := s.signInWith(t.Context(), client); !errors.Is(err, web.ErrInvalidCallback) || !reflect.ValueOf(got).IsZero() {
				t.Fatal("accepted Logout Token as ID token", err)
			}
			claims := map[string]any{"iss": fixtureIssuer, "sub": "private-sub", "aud": "client"}
			maps.Copy(claims, tc.claims)
			hint := zlynauth.NewSecret(s.sign(claims, "ID token"))
			if req, err := client.PrepareLogout(web.LogoutOptions{IDTokenHint: hint}); err == nil || req.Endpoint() != "" {
				t.Fatal("accepted Logout Token as stored hint")
			}
			s.tokenTypeFor = map[string]string{"UserInfo": tc.typ}
			s.claims = nil
			s.profileClaims = tc.claims
			if got, err := s.signInWith(t.Context(), client); err != nil || got.Identity.Name != "ID token" || got.Identity.Subject != "test-person" {
				t.Fatal("Logout Token at UserInfo changed the verified profile", err)
			}
		})
	}
	s.unsignedInfo = true
	s.profileClaims = map[string]any{"events": map[string]any{logoutEventURI: map[string]any{}}}
	if got, err := s.signIn(); err != nil || got.Identity.Name != "UserInfo" {
		t.Fatal("ordinary unsigned JSON UserInfo changed behavior", err)
	}
}

func TestLogoutTokenUsesRegisteredIDTokenAlgorithm(t *testing.T) {
	s := logoutIssuer(t)
	s.advertised = map[string][]string{"id_token_signing_alg_values_supported": {"Ed25519", "RS256"}}
	cfg := s.config()
	cfg.IDTokenSigningAlgorithm = zlynauth.RS256
	client, err := web.New(t.Context(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	// The Ed25519 key is published and registered for UserInfo, and the
	// issuer advertises Ed25519 for ID tokens. This client registered RS256.
	raw := s.sign(logoutClaims(time.Now()), "logout")
	if got, err := client.VerifyLogoutToken(t.Context(), raw); !errors.Is(err, web.ErrInvalidLogoutToken) || got != (web.LogoutEvent{}) {
		t.Fatal("accepted a Logout Token using an unregistered algorithm", err)
	}
}

type failOnReadBody struct {
	read bool
}

func (b *failOnReadBody) Read([]byte) (int, error) {
	b.read = true
	return 0, errors.New("unexpected body read")
}

func (*failOnReadBody) Close() error { return nil }

func TestVerifyBackChannelLogoutUnavailableDoesNotReadBody(t *testing.T) {
	s := logoutIssuer(t)
	s.logoutMetadata = nil
	client, err := web.New(t.Context(), s.config())
	if err != nil {
		t.Fatal(err)
	}
	body := &failOnReadBody{}
	req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/logout", body)
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	got, err := client.VerifyBackChannelLogout(req)
	if !errors.Is(err, web.ErrBackChannelLogoutUnavailable) || got != (web.LogoutEvent{}) {
		t.Fatalf("got (%v, %v), want zero event and ErrBackChannelLogoutUnavailable", got, err)
	}
	if body.read {
		t.Fatal("VerifyBackChannelLogout read request body when back-channel logout is unavailable")
	}
	invalid := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/logout", body)
	got, err = client.VerifyBackChannelLogout(invalid)
	if !errors.Is(err, web.ErrBackChannelLogoutUnavailable) || got != (web.LogoutEvent{}) {
		t.Fatalf("invalid method got (%v, %v), want zero event and ErrBackChannelLogoutUnavailable", got, err)
	}
	if body.read {
		t.Fatal("VerifyBackChannelLogout read request body on non-POST when unavailable")
	}
}
