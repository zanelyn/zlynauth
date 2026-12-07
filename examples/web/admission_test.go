package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/zanelyn/zlynauth"
	"github.com/zanelyn/zlynauth/web"
)

// pausedLogin stops exactly once, after the public client verifies an ID Token
// and before the application receives the identity for admission.
type pausedLogin struct {
	*web.Client
	once     sync.Once
	verified chan struct{}
	resume   chan struct{}
}

func (p *pausedLogin) Callback(w http.ResponseWriter, r *http.Request) (web.CallbackResult, error) {
	result, err := p.Client.Callback(w, r)
	if err == nil {
		p.once.Do(func() {
			close(p.verified)
			<-p.resume
		})
	}
	return result, err
}

func signedToken(t *testing.T, key ed25519.PrivateKey, claims map[string]any) string {
	t.Helper()
	raw, err := json.Marshal(claims)
	if err != nil {
		t.Fatal(err)
	}
	encode := base64.RawURLEncoding.EncodeToString
	input := encode([]byte(`{"alg":"Ed25519","kid":"test"}`)) + "." + encode(raw)
	return input + "." + encode(ed25519.Sign(key, []byte(input)))
}

func TestSignedLogoutBeforeFirstAdmission(t *testing.T) {
	const clientID = "client"
	const origin = "https://app.example"
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	issuer := httptest.NewTLSServer(mux)
	t.Cleanup(issuer.Close)
	jsonResponse := func(w http.ResponseWriter, data any) {
		w.Header().Set("Content-Type", "application/json")
		if err := json.NewEncoder(w).Encode(data); err != nil {
			t.Error(err)
		}
	}
	mux.HandleFunc("GET /.well-known/openid-configuration", func(w http.ResponseWriter, _ *http.Request) {
		jsonResponse(w, map[string]any{
			"issuer": issuer.URL, "authorization_endpoint": issuer.URL + "/auth", "token_endpoint": issuer.URL + "/token", "jwks_uri": issuer.URL + "/keys",
			"response_types_supported": []string{"code"}, "id_token_signing_alg_values_supported": []string{"Ed25519"},
			"code_challenge_methods_supported": []string{"S256"},
			"backchannel_logout_supported":     true, "backchannel_logout_session_supported": true,
		})
	})
	mux.HandleFunc("GET /keys", func(w http.ResponseWriter, _ *http.Request) {
		jsonResponse(w, map[string]any{"keys": []map[string]string{{"kty": "OKP", "crv": "Ed25519", "kid": "test", "x": base64.RawURLEncoding.EncodeToString(pub)}}})
	})
	// The fixture uses the attempt nonce as its authorization code.
	mux.HandleFunc("POST /token", func(w http.ResponseWriter, r *http.Request) {
		now := time.Now()
		token := signedToken(t, key, map[string]any{"iss": issuer.URL, "aud": clientID, "sub": "alice", "sid": "one", "nonce": r.PostFormValue("code"), "iat": now.Unix(), "exp": now.Add(time.Minute).Unix()})
		jsonResponse(w, map[string]string{"id_token": token, "token_type": "Bearer", "access_token": "fixture"})
	})
	client, err := web.New(t.Context(), web.Config{Issuer: issuer.URL, ClientID: clientID, ClientSecret: zlynauth.NewSecret("fixture"), HTTPClient: issuer.Client(), IDTokenSigningAlgorithm: zlynauth.Ed25519, RedirectURI: origin + callbackPath})
	if err != nil {
		t.Fatal(err)
	}
	for _, scope := range []string{"sid", "subject"} {
		t.Run(scope, func(t *testing.T) {
			login := &pausedLogin{Client: client, verified: make(chan struct{}), resume: make(chan struct{})}
			resume := sync.OnceFunc(func() { close(login.resume) })
			defer resume()
			app := &application{login: login, clientID: clientID, accounts: map[string]map[string]string{issuer.URL: {"alice": "local"}}, sessions: newSessionStore()}
			routes := app.routes()
			begin := func() *http.Request {
				t.Helper()
				w := httptest.NewRecorder()
				routes.ServeHTTP(w, httptest.NewRequestWithContext(t.Context(), http.MethodGet, origin+"/login", nil))
				location, err := url.Parse(w.Header().Get("Location"))
				if err != nil || w.Code != http.StatusFound {
					t.Fatal("could not start sign-in", err)
				}
				query := url.Values{"code": {location.Query().Get("nonce")}, "state": {location.Query().Get("state")}}
				req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, origin+callbackPath+"?"+query.Encode(), nil)
				for _, c := range (&http.Response{Header: w.Header()}).Cookies() {
					req.AddCookie(c)
				}
				return req
			}
			pending := begin()
			done := make(chan *httptest.ResponseRecorder, 1)
			go func() {
				w := httptest.NewRecorder()
				routes.ServeHTTP(w, pending)
				done <- w
			}()
			select {
			case <-login.verified:
			case w := <-done:
				t.Fatalf("callback returned %d before ID Token verification", w.Code)
			}
			now := time.Now()
			claims := map[string]any{"iss": issuer.URL, "aud": clientID, "jti": "logout", "iat": now.Unix(), "exp": now.Add(time.Minute).Unix(), "events": map[string]any{"http://schemas.openid.net/event/backchannel-logout": map[string]any{}}}
			if scope == "sid" {
				claims["sid"] = "one"
			} else {
				claims["sub"] = "alice"
			}
			form := url.Values{"logout_token": {signedToken(t, key, claims)}}.Encode()
			deliver := func() {
				t.Helper()
				req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, backChannelLogoutPath, strings.NewReader(form))
				req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
				w := httptest.NewRecorder()
				routes.ServeHTTP(w, req)
				if w.Code != http.StatusOK {
					t.Fatalf("logout returned %d", w.Code)
				}
			}
			deliver()
			resume()
			rejected := <-done
			if rejected.Code != http.StatusConflict || len(app.sessions.bearers) != 0 {
				t.Fatalf("first callback returned %d and left %d sessions", rejected.Code, len(app.sessions.bearers))
			}
			for _, c := range (&http.Response{Header: rejected.Header()}).Cookies() {
				if c.Name == sessionCookie {
					t.Fatal("rejected callback issued an application session cookie")
				}
			}
			fresh := begin()
			deliver() // A retry must preserve an attempt begun after the original commit.
			w := httptest.NewRecorder()
			routes.ServeHTTP(w, fresh)
			if w.Code != http.StatusSeeOther {
				t.Fatalf("fresh callback returned %d", w.Code)
			}
			var bearer string
			for _, c := range (&http.Response{Header: w.Header()}).Cookies() {
				if c.Name == sessionCookie {
					bearer = c.Value
				}
			}
			deliver()
			if app.sessions.load(bearer).account != "local" {
				t.Fatal("fresh sign-in lost its session after redelivery")
			}
		})
	}
}
