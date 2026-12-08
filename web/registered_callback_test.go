package web_test

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"reflect"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/zanelyn/zlynauth"
	"github.com/zanelyn/zlynauth/internal/josetest"
	"github.com/zanelyn/zlynauth/web"
)

// callbackIssuer supplies a real signed token for each browser-generated nonce.
type callbackIssuer struct {
	t              *testing.T
	key            crypto.Signer
	alg            zlynauth.SigningAlgorithm
	atHash         string
	accessToken    string
	offline        bool
	extraIDMembers string
	omitClaim      string
	profileClaims  map[string]any
	nonce          string
	claims         map[string]any
	jsonUserInfo   bool
	unsignedInfo   bool
	profileCalls   int
	tokenStatus    int
	tokenBody      string
	tokenType      string
	keysStatus     int
	extraKeys      []josetest.Key
	omitKidFor     string
	waitPath       string
	waitDone       chan struct{}
	advertised     map[string][]string
	logoutMetadata map[string]any
	signAs         map[string]zlynauth.SigningAlgorithm
	tokenTypeFor   map[string]string
}

const fixtureIssuer = "https://issuer.example"

func (s *callbackIssuer) RoundTrip(r *http.Request) (*http.Response, error) {
	if r.URL.Path == s.waitPath {
		<-r.Context().Done()
		if s.waitDone != nil {
			close(s.waitDone)
		}
		return nil, r.Context().Err()
	}
	if s.offline {
		s.t.Fatal("unexpected network request")
	}
	w := httptest.NewRecorder()
	w.Header().Set("Content-Type", "application/json")
	switch r.URL.Path {
	case "/.well-known/openid-configuration":
		metadata := map[string]any{
			"issuer": fixtureIssuer, "authorization_endpoint": fixtureIssuer + "/authorize", "token_endpoint": fixtureIssuer + "/token",
			"code_challenge_methods_supported": []string{"S256"},
			"jwks_uri":                         fixtureIssuer + "/keys", "userinfo_endpoint": fixtureIssuer + "/profile", "response_types_supported": []string{"code"}, "end_session_endpoint": fixtureIssuer + "/logout",
			"id_token_signing_alg_values_supported": []string{string(s.alg)}, "userinfo_signing_alg_values_supported": []string{string(s.alg)},
		}
		for name, algorithms := range s.advertised {
			metadata[name] = algorithms
		}
		for name, value := range s.logoutMetadata {
			metadata[name] = value
		}
		s.write(w, metadata)
	case "/keys":
		if s.keysStatus != 0 {
			w.WriteHeader(s.keysStatus)
			break
		}
		fixtureKeys(s.t, s.key, "fixture", s.alg, s.extraKeys...).ServeHTTP(w, r)
	case "/token":
		if s.tokenStatus != 0 {
			w.Header().Set("Content-Type", s.tokenType)
			w.WriteHeader(s.tokenStatus)
			if _, err := io.WriteString(w, s.tokenBody); err != nil {
				s.t.Fatal(err)
			}
			break
		}
		claims := map[string]any{
			"iss": fixtureIssuer, "aud": "client", "sub": "test-person", "nonce": s.nonce,
			"iat": time.Now().Unix(), "exp": time.Now().Add(time.Hour).Unix(), "name": "ID token",
		}
		delete(claims, s.omitClaim)
		if s.atHash != "" {
			claims["at_hash"] = s.atHash
		}
		for name, value := range s.claims {
			claims[name] = value
		}
		access := s.accessToken
		if access == "" {
			access = "fixture"
		}
		s.write(w, map[string]string{"id_token": s.sign(claims, "ID token"), "access_token": access, "token_type": "Bearer"})
	case "/profile":
		s.profileCalls++
		wantToken := s.accessToken
		if wantToken == "" {
			wantToken = "fixture"
		}
		wantType := "application/jwt"
		if s.unsignedInfo {
			wantType = "application/json"
		}
		if r.Header.Get("Accept") != wantType || r.Header.Get("Authorization") != "Bearer "+wantToken {
			s.t.Fatal("invalid UserInfo request")
		}
		profile := map[string]any{"iss": fixtureIssuer, "aud": "client", "sub": "test-person", "name": "UserInfo"}
		for name, value := range s.profileClaims {
			profile[name] = value
		}
		if s.jsonUserInfo || s.unsignedInfo {
			s.write(w, profile)
			break
		}
		w.Header().Set("Content-Type", "application/jwt")
		if _, err := io.WriteString(w, s.sign(profile, "UserInfo")); err != nil {
			s.t.Fatal(err)
		}
	default:
		s.t.Fatal("unexpected issuer endpoint")
	}
	return w.Result(), nil
}

func (s *callbackIssuer) write(w http.ResponseWriter, value any) {
	s.t.Helper()
	if err := json.NewEncoder(w).Encode(value); err != nil {
		s.t.Fatal(err)
	}
}

func (s *callbackIssuer) sign(claims map[string]any, kind string) string {
	s.t.Helper()
	data, err := json.Marshal(claims)
	if err != nil {
		s.t.Fatal(err)
	}
	payload := string(data)
	if kind == "ID token" && s.extraIDMembers != "" {
		payload = strings.TrimSuffix(payload, "}") + s.extraIDMembers + "}"
	}
	kid := "fixture"
	if kind == s.omitKidFor {
		kid = ""
	}
	alg := s.alg
	if override := s.signAs[kind]; override != "" {
		alg = override
	}
	header := map[string]any{}
	if kid != "" {
		header["kid"] = kid
	}
	if typ := s.tokenTypeFor[kind]; typ != "" {
		header["typ"] = typ
	}
	return josetest.Sign(s.t, string(alg), s.key, header, []byte(payload))
}

func (s *callbackIssuer) config() web.Config {
	infoAlgorithm := s.alg
	if s.unsignedInfo {
		infoAlgorithm = ""
	}
	return web.Config{
		Issuer: fixtureIssuer, ClientID: "client", ClientSecret: zlynauth.NewSecret("fixture"), RedirectURI: callbackURL,
		HTTPClient: &http.Client{Transport: s}, Scopes: []string{"openid", "profile"},
		IDTokenSigningAlgorithm: s.alg, UserInfoSigningAlgorithm: infoAlgorithm,
	}
}

func (s *callbackIssuer) client() *web.Client {
	s.t.Helper()
	client, err := web.New(s.t.Context(), s.config())
	if err != nil {
		s.t.Fatal(err)
	}
	return client
}

func (s *callbackIssuer) signIn() (web.CallbackResult, error) {
	s.t.Helper()
	return s.signInWith(s.t.Context(), s.client())
}

func (s *callbackIssuer) signInWith(ctx context.Context, client *web.Client) (web.CallbackResult, error) {
	s.t.Helper()
	w := httptest.NewRecorder()
	if err := deliverLogin(client, w, httptest.NewRequestWithContext(ctx, http.MethodGet, "https://app.example/login", nil), web.LoginOptions{}); err != nil {
		s.t.Fatal(err)
	}
	location, err := url.Parse(w.Header().Get("Location"))
	if err != nil {
		s.t.Fatal(err)
	}
	s.nonce = location.Query().Get("nonce")
	query := url.Values{"state": {location.Query().Get("state")}, "code": {"accepted"}}
	r := httptest.NewRequestWithContext(ctx, http.MethodGet, callbackURL+"?"+query.Encode(), nil)
	r.AddCookie((&http.Response{Header: w.Header()}).Cookies()[0])
	return client.Callback(httptest.NewRecorder(), r)
}

func TestCallbackRegisteredSigningAlgorithms(t *testing.T) {
	t.Parallel()
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	// Left halves of independently calculated SHA-256, SHA-384 and SHA-512 digests of "fixture".
	const (
		atHash256 = "8W0F7GspJI0sYa2x6SY_eA"
		atHash384 = "s3MKKe9Y1hXTefIq0peS2mKUdvuX1Dqt"
		atHash512 = "lOlQ7aSocOZWXUThS5DxbAo4HNaTBFKcgfa9QIrxPFE"
	)
	for _, tc := range []struct {
		alg    zlynauth.SigningAlgorithm
		curve  elliptic.Curve
		atHash string
	}{
		{zlynauth.RS256, nil, atHash256}, {zlynauth.RS384, nil, atHash384}, {zlynauth.RS512, nil, atHash512},
		{zlynauth.PS256, nil, atHash256}, {zlynauth.PS384, nil, atHash384}, {zlynauth.PS512, nil, atHash512},
		{zlynauth.ES256, elliptic.P256(), atHash256}, {zlynauth.ES384, elliptic.P384(), atHash384}, {zlynauth.ES512, elliptic.P521(), atHash512},
	} {
		t.Run(string(tc.alg), func(t *testing.T) {
			s := &callbackIssuer{t: t, alg: tc.alg, key: rsaKey, atHash: tc.atHash}
			if tc.curve != nil {
				key, err := ecdsa.GenerateKey(tc.curve, rand.Reader)
				if err != nil {
					t.Fatal(err)
				}
				s.key = key
			}
			got, err := s.signIn()
			if err != nil || got.Identity.Subject != "test-person" || got.Identity.Name != "UserInfo" {
				t.Fatalf("signed ID token and UserInfo: %v, %q", err, got.Identity.Name)
			}
			s.jsonUserInfo = true
			got, err = s.signIn()
			if err != nil || got.Identity.Name != "ID token" {
				t.Fatalf("JSON downgrade changed verified profile: %v, %q", err, got.Identity.Name)
			}
			s.claims = map[string]any{"at_hash": "A" + tc.atHash[1:]}
			if got, err := s.signIn(); !errors.Is(err, web.ErrInvalidCallback) || !reflect.ValueOf(got).IsZero() {
				t.Fatal("accepted ID token with a mismatched at_hash")
			}
		})
	}
}

func TestCallbackRequiresKeyIDForMultiplePublishedKeys(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	other, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	s := &callbackIssuer{t: t, alg: zlynauth.ES256, key: key,
		extraKeys: []josetest.Key{{Key: other.Public(), KeyID: "other", Algorithm: "ES384"}}, omitKidFor: "ID token"}
	if got, err := s.signIn(); !errors.Is(err, web.ErrInvalidCallback) || !reflect.ValueOf(got).IsZero() {
		t.Fatal("accepted ID token without kid when the issuer published multiple keys")
	}
	s.omitKidFor = "UserInfo"
	if got, err := s.signIn(); err != nil || got.Identity.Subject != "test-person" || got.Identity.Name != "ID token" {
		t.Fatal("unsigned identity change or failed callback when UserInfo omitted kid", err)
	}
}

func TestCallbackBearerTokenSyntax(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	// #nosec G101 -- This test value exercises every permitted Bearer character class.
	s := &callbackIssuer{t: t, alg: zlynauth.ES256, key: key, accessToken: "Az0-._~+/==="}
	if got, err := s.signIn(); err != nil || got.Identity.Name != "UserInfo" || s.profileCalls != 1 {
		t.Fatal("valid Bearer credential failed to retrieve UserInfo", err)
	}
	for _, tc := range []struct{ token, atHash string }{
		{"private token", ""},
		{"private\tvalue", ""},
		{"private\r\n", ""},
		{"private\x00", ""},
		// A matching hash over the UTF-8 bytes cannot make a non-ASCII token valid.
		{"private\u00e9", "G-R0v_DuQSKSV1vuM034Pw"},
		{"=private", ""},
		{"private=value", ""},
		{"private,", ""},
	} {
		s.accessToken, s.atHash = tc.token, tc.atHash
		if got, err := s.signIn(); !errors.Is(err, web.ErrInvalidCallback) || !reflect.ValueOf(got).IsZero() || s.profileCalls != 1 {
			t.Fatal("malformed Bearer credential reached UserInfo or produced an identity", err)
		} else if strings.Contains(err.Error(), "private") {
			t.Fatal("callback error disclosed the access token")
		}
	}
}

func TestCallbackIDTokenClaims(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	synctest.Test(t, func(t *testing.T) {
		time.Sleep(123456789 * time.Nanosecond)
		now := time.Now()
		at := func(d time.Duration) json.RawMessage {
			ts := now.Add(d)
			return json.RawMessage(fmt.Sprintf("%d.%09d", ts.Unix(), ts.Nanosecond()))
		}
		for _, name := range []string{"exp", "iat"} {
			s := &callbackIssuer{t: t, alg: zlynauth.ES256, key: key, omitClaim: name}
			if got, err := s.signIn(); !errors.Is(err, web.ErrInvalidCallback) || !reflect.ValueOf(got).IsZero() {
				t.Errorf("missing %s: wrong rejection: %v", name, err)
			}
		}
		for _, tc := range []struct {
			name  string
			times map[string]any
			valid bool
		}{
			{"fractional unexpired", map[string]any{"exp": at(time.Nanosecond)}, true},
			{"at expiration", map[string]any{"exp": at(0)}, false},
			{"early iat", map[string]any{"iat": at(time.Minute)}, true},
			{"future iat", map[string]any{"iat": at(time.Minute + time.Nanosecond)}, false},
			{"early nbf", map[string]any{"nbf": at(time.Minute)}, true},
			{"future nbf", map[string]any{"nbf": at(time.Minute + time.Nanosecond)}, false},
			{"iat equals exp", map[string]any{"iat": at(time.Second), "exp": at(time.Second)}, false},
			{"iat exceeds exp", map[string]any{"iat": at(time.Second + time.Nanosecond), "exp": at(time.Second)}, false},
			{"nbf equals exp", map[string]any{"nbf": at(time.Second), "exp": at(time.Second)}, false},
			{"nbf exceeds exp", map[string]any{"nbf": at(time.Second + time.Nanosecond), "exp": at(time.Second)}, false},
			{"quoted nbf", map[string]any{"nbf": "1"}, false},
			{"null iat", map[string]any{"iat": nil}, false},
			{"out of range", map[string]any{"exp": json.RawMessage("1e40")}, false},
			{"subnanosecond", map[string]any{"iat": json.RawMessage("1e-10")}, false},
			{"exponent", map[string]any{"exp": json.RawMessage("253402300799999999999e-9")}, true},
		} {
			s := &callbackIssuer{t: t, alg: zlynauth.ES256, key: key, claims: tc.times}
			got, err := s.signIn()
			if tc.valid {
				if err != nil || got.Identity.Subject != "test-person" {
					t.Errorf("%s: unexpected rejection: %v", tc.name, err)
				}
			} else if !errors.Is(err, web.ErrInvalidCallback) || !reflect.ValueOf(got).IsZero() {
				t.Errorf("%s: wrong rejection: %v", tc.name, err)
			}

			s.claims, s.profileClaims = nil, tc.times
			got, err = s.signIn()
			want := "ID token"
			if tc.valid {
				want = "UserInfo"
			}
			if err != nil || got.Identity.Subject != "test-person" || got.Identity.Name != want {
				t.Errorf("%s: signed UserInfo gave name %q, error %v", tc.name, got.Identity.Name, err)
			}
		}
	})
}

func TestCallbackIDTokenSubject(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, subject, extraMembers string
		valid                       bool
	}{
		{"maximum subject", strings.Repeat("~", 255), "", true},
		{"long subject", strings.Repeat("s", 256), "", false},
		{"non-ASCII subject", "caf\u00e9", "", false},
		{"subject with space", "a b", "", false},
		{"subject control byte", "s\x7f", "", false},
		{"case alias ignored", "person", `,"SUB":"another"`, true},
		{"only uppercase subject", "", `,"SUB":"another"`, false},
		{"duplicate subject", "person", `,"sub":"person"`, false},
		{"escaped duplicate subject", "person", `,"s\u0075b":"person"`, false},
		{"malformed distributed claims ignored", "person", `,"_claim_names":false,"_claim_sources":42`, true},
		{"unresolved claim source ignored", "person", `,"_claim_names":{"email":"missing"},"_claim_sources":{}`, true},
		{"distributed claim sources ignored", "person", `,"_claim_names":{"email":"source"},"_claim_sources":{"source":{"endpoint":"https://claims.example/user","access_token":"fixture"}}`, true},
	} {
		s := &callbackIssuer{t: t, alg: zlynauth.ES256, key: key, extraIDMembers: tc.extraMembers}
		if tc.subject == "" {
			s.omitClaim = "sub"
		} else {
			s.claims = map[string]any{"sub": tc.subject}
		}
		got, err := s.signIn()
		if tc.valid {
			if err != nil || got.Identity.Subject != tc.subject || got.Identity.Email != "" {
				t.Errorf("%s: subject or email changed, error %v", tc.name, err)
			}
		} else if !errors.Is(err, web.ErrInvalidCallback) || !reflect.ValueOf(got).IsZero() {
			t.Errorf("%s: wrong rejection: %v", tc.name, err)
		}
	}
}

func TestCallbackTokenEndpointFailures(t *testing.T) {
	const temporary = `{"error":"temporarily_unavailable","error_description":"private"}`
	const rejected = `{"error":"invalid_client","error_description":"private"}`
	for _, tc := range []struct {
		name            string
		status          int
		mediaType, body string
		want            error
	}{
		{"HTTP 200 HTML page", 200, "text/html", "<p>private</p>", nil},
		{"HTTP 200 error response", 200, "application/json", rejected, nil},
		{"HTTP 200 contradictory response", 200, "application/json", `{"id_token":"private","access_token":"private","token_type":"Bearer","error_description":"private"}`, nil},
		{"HTTP 200 missing grant", 200, "application/json", `{}`, nil},
		{"HTTP 200 oversized grant", 200, "application/json", "private" + strings.Repeat(" ", 1<<20), nil},
		{"unexpected created status", 201, "application/json", `{}`, nil},
		{"unexpected redirect", 302, "text/html", "<p>private</p>", nil},
		{"forbidden HTML", 403, "text/html", "<p>private</p>", nil},
		{"unverifiable ID token", 200, "application/json", `{"id_token":"fixture","token_type":"Bearer","access_token":"fixture"}`, web.ErrInvalidCallback},
		{"invalid grant", 400, "application/json", `{"error":"invalid_grant"}`, web.ErrInvalidCallback},
		{"client rejected", 400, "application/json", rejected, web.ErrClientAuthenticationRejected},
		{"client unauthorized", 401, "application/json", rejected, web.ErrClientAuthenticationRejected},
		{"unauthorized without details", 401, "", "", nil},
		{"unauthorized HTML", 401, "text/html", rejected, nil},
		{"contradictory response", 401, "application/json", `{"error":"invalid_client","id_token":"private"}`, nil},
		{"token type mixed with error", 400, "application/json", `{"error":"invalid_client","token_type":"Bearer"}`, nil},
		{"malformed description", 401, "application/json", `{"error":"invalid_client","error_description":null}`, nil},
		{"invalid JSON", 401, "application/json", `{"error":`, nil},
		{"duplicate error", 401, "application/json", `{"error":"invalid_client","error":"invalid_client"}`, nil},
		{"contradictory HTTP status", 401, "application/json", `{"error":"invalid_grant"}`, nil},
		{"throttled", 429, "", "private", web.ErrProviderUnavailable},
		{"unavailable", 503, "", "private", web.ErrProviderUnavailable},
		{"provider error", 400, "application/json", temporary, web.ErrProviderUnavailable},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := &callbackIssuer{t: t, alg: zlynauth.RS256, tokenStatus: tc.status, tokenType: tc.mediaType, tokenBody: tc.body}
			got, err := s.signIn()
			if err == nil || !reflect.ValueOf(got).IsZero() || strings.Contains(err.Error(), "private") {
				t.Fatal("failed token exchange exposed private data or succeeded")
			}
			for _, category := range []error{web.ErrInvalidCallback, web.ErrClientAuthenticationRejected, web.ErrProviderUnavailable} {
				if errors.Is(err, category) != errors.Is(tc.want, category) {
					t.Fatalf("unexpected error category %v: %v", category, err)
				}
			}
		})
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	s := &callbackIssuer{t: t, alg: zlynauth.ES256, key: key, keysStatus: http.StatusServiceUnavailable}
	if got, err := s.signIn(); !errors.Is(err, web.ErrProviderUnavailable) || !reflect.ValueOf(got).IsZero() {
		t.Fatal("JWKS outage was not reported as provider unavailable")
	}
}

func TestWebCallerAndHTTPDeadlines(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{"/.well-known/openid-configuration", "/token", "/keys"} {
		for _, deadline := range []string{"caller", "HTTP"} {
			t.Run(path+"/"+deadline, func(t *testing.T) {
				synctest.Test(t, func(t *testing.T) {
					s := &callbackIssuer{t: t, alg: zlynauth.ES256, key: key, waitPath: path, waitDone: make(chan struct{})}
					ctx := t.Context()
					if deadline == "caller" {
						var cancel context.CancelFunc
						ctx, cancel = context.WithTimeout(ctx, time.Second)
						defer cancel()
					}
					client, err := web.New(ctx, web.Config{Issuer: fixtureIssuer, ClientID: "client",
						ClientSecret: zlynauth.NewSecret("fixture"), RedirectURI: callbackURL, IDTokenSigningAlgorithm: s.alg,
						HTTPClient: &http.Client{Transport: s, Timeout: 2 * time.Second}})
					if err == nil {
						_, err = s.signInWith(ctx, client)
					}
					if !errors.Is(err, context.DeadlineExceeded) || errors.Is(err, web.ErrProviderUnavailable) != (deadline == "HTTP") {
						t.Fatalf("unexpected error for %s deadline: %v", deadline, err)
					}
					if deadline == "caller" && err != ctx.Err() { //nolint:errorlint // The caller gets the exact context error.
						t.Fatal("caller deadline was wrapped")
					}
					// The shared JWKS request can outlive the caller until its HTTP deadline.
					<-s.waitDone
				})
			})
		}
	}
}

func TestDiscoveryPreservesBodyReadTimeout(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const timeout = time.Second
		reading := make(chan struct{})
		client := &http.Client{Transport: discoveryBodyTransport{reading: reading}, Timeout: timeout}
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		done := make(chan error, 1)
		go func() {
			_, err := web.New(ctx, web.Config{Issuer: fixtureIssuer, ClientID: "client",
				ClientSecret: zlynauth.NewSecret("fixture"), RedirectURI: callbackURL, HTTPClient: client})
			done <- err
		}()

		synctest.Wait()
		select {
		case <-reading:
		case err := <-done:
			t.Fatalf("discovery returned before reading the body: %v", err)
		default:
			t.Fatal("discovery did not start reading the body")
		}

		time.Sleep(timeout)
		synctest.Wait()
		select {
		case err := <-done:
			if !errors.Is(err, context.DeadlineExceeded) || !errors.Is(err, web.ErrProviderUnavailable) {
				t.Fatalf("discovery body timeout: %v", err)
			}
		default:
			t.Fatal("discovery did not return at the HTTP deadline")
		}
	})
}

type discoveryBodyTransport struct{ reading chan struct{} }

func (tr discoveryBodyTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	return &http.Response{
		StatusCode: http.StatusOK,
		Header:     http.Header{"Content-Type": {"application/json"}},
		Body:       discoveryTimeoutBody{ctx: req.Context(), reading: tr.reading},
	}, nil
}

type discoveryTimeoutBody struct {
	ctx     context.Context
	reading chan struct{}
}

func (b discoveryTimeoutBody) Read([]byte) (int, error) {
	close(b.reading)
	<-b.ctx.Done()
	return 0, b.ctx.Err()
}

func (discoveryTimeoutBody) Close() error { return nil }

type cancelOnDiscoveryClose struct {
	*callbackIssuer
	cancel context.CancelFunc
}

func (tr cancelOnDiscoveryClose) RoundTrip(req *http.Request) (*http.Response, error) {
	res, err := tr.callbackIssuer.RoundTrip(req)
	if err == nil {
		res.Body = cancelOnCloseBody{res.Body, tr.cancel}
	}
	return res, err
}

type cancelOnCloseBody struct {
	io.ReadCloser
	cancel context.CancelFunc
}

func (b cancelOnCloseBody) Close() error {
	b.cancel()
	return b.ReadCloser.Close()
}

func TestDiscoveryPreservesCancellationDuringBodyClose(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	s := &callbackIssuer{t: t, alg: zlynauth.ES256}
	cfg := s.config()
	cfg.HTTPClient.Transport = cancelOnDiscoveryClose{s, cancel}
	if client, err := web.New(ctx, cfg); client != nil || err != context.Canceled { //nolint:errorlint // The caller gets the exact context error.
		t.Fatalf("discovery returned client=%t, err=%v after cancellation during Body.Close", client != nil, err)
	}
}
