package web_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"reflect"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/oauth2"

	"github.com/zanelyn/zlynauth"
	"github.com/zanelyn/zlynauth/web"
)

// sharedStore models a caller-owned table with one record per digest pair.
type sharedStore struct {
	fail    error
	mu      sync.Mutex
	pending map[web.TransactionKey]sharedRecord
}

type sharedRecord struct {
	data    []byte
	expires time.Time
}

func (s *sharedStore) Save(ctx context.Context, key web.TransactionKey, payload []byte, expiresAt time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return err
	}
	if s.fail != nil {
		return s.fail
	}
	s.pending[key] = sharedRecord{bytes.Clone(payload), expiresAt}
	return nil
}

func (s *sharedStore) Consume(ctx context.Context, key web.TransactionKey, now time.Time) ([]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if s.fail != nil {
		return nil, s.fail
	}
	rec, ok := s.pending[key]
	delete(s.pending, key)
	if !ok || !now.Before(rec.expires) {
		return nil, web.ErrInvalidCallback
	}
	return rec.data, nil
}

func TestWebSignInReturnsVerifiedIdentity(t *testing.T) {
	t.Parallel()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	const keyID = "fixture"
	mux := http.NewServeMux()
	mux.Handle("GET /keys", fixtureKeys(t, key, keyID, zlynauth.RS256))
	server := httptest.NewTLSServer(mux)
	t.Cleanup(server.Close)
	endpoint := server.URL + "/logout?tenant=a%2Fb&other=fixed?"
	mux.HandleFunc("GET /.well-known/openid-configuration", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if err := json.NewEncoder(w).Encode(map[string]any{
			"issuer": server.URL, "authorization_endpoint": server.URL + "/auth", "token_endpoint": server.URL + "/token",
			"jwks_uri": server.URL + "/keys", "end_session_endpoint": endpoint,
			"code_challenge_methods_supported":               []string{"S256"},
			"authorization_response_iss_parameter_supported": true,
			"response_types_supported":                       []string{"code"}, "id_token_signing_alg_values_supported": []string{"RS256"},
		}); err != nil {
			t.Error(err)
		}
	})
	cfg := web.Config{
		Issuer: server.URL, ClientID: "web", ClientSecret: zlynauth.NewSecret("fixture"), HTTPClient: server.Client(),
		RedirectURI:           callbackURL + "?tenant=a%2fb&view=one&view=two&name=state",
		PostLogoutRedirectURI: "https://app.example/signed-out?lang=en",
	}
	client, err := web.New(t.Context(), cfg)
	if err != nil {
		t.Fatal(err)
	}

	store := &sharedStore{pending: make(map[web.TransactionKey]sharedRecord)}
	client = client.WithTransactionStore(store, "1")
	begin := httptest.NewRecorder()
	if err := deliverLogin(client, begin, httptest.NewRequestWithContext(t.Context(), http.MethodGet, "https://app.example/login", nil), web.LoginOptions{AppData: zlynauth.NewSecret("private\xffdeep-link")}); err != nil {
		t.Fatal(err)
	}
	redirect := begin.Result()
	defer func() {
		if err := redirect.Body.Close(); err != nil {
			t.Error(err)
		}
	}()
	location, err := redirect.Location()
	if err != nil {
		t.Fatal(err)
	}
	auth := location.Query()
	if got := auth.Get("redirect_uri"); got != cfg.RedirectURI {
		t.Errorf("authorization redirect_uri = %q, want %q", got, cfg.RedirectURI)
	}
	if redirect.StatusCode != http.StatusFound || location.Scheme+"://"+location.Host+location.Path != server.URL+"/auth" ||
		auth.Get("code_challenge_method") != "S256" || auth.Get("nonce") == "" || auth.Get("state") == "" || len(redirect.Cookies()) != 1 {
		t.Fatal("Begin did not start a browser-bound authorization code flow")
	}

	now := time.Now()
	claims := fmt.Sprintf(`{"iss":%q,"sub":"user-42","aud":"web","nonce":%q,"iat":%d,"exp":%d,"name":"Ada","email":"ada@example.org","picture":"https://app.example/ada.jpg"}`,
		server.URL, auth.Get("nonce"), now.Unix(), now.Add(time.Minute).Unix())
	idToken := signFixture(t, key, keyID, zlynauth.RS256, claims)
	var exchanges atomic.Int32
	mux.HandleFunc("POST /token", func(w http.ResponseWriter, r *http.Request) {
		exchanges.Add(1)
		if id, secret, ok := r.BasicAuth(); !ok || id != cfg.ClientID || secret != cfg.ClientSecret.Value() {
			t.Error("token request did not authenticate the registered client")
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		if err := r.ParseForm(); err != nil {
			t.Error(err)
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		verifier := r.PostForm.Get("code_verifier")
		if r.PostForm.Get("code") != "authorized" || r.PostForm.Get("redirect_uri") != cfg.RedirectURI ||
			verifier == "" || oauth2.S256ChallengeFromVerifier(verifier) != auth.Get("code_challenge") {
			t.Error("token request did not match this authorization")
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		if err := json.NewEncoder(w).Encode(map[string]string{"id_token": idToken, "access_token": "access", "token_type": "Bearer"}); err != nil {
			t.Error(err)
		}
	})

	cookie := redirect.Cookies()[0]
	query := url.Values{"state": {auth.Get("state")}, "code": {"authorized"}}
	for _, issuers := range [][]string{{"https://other.example"}, {server.URL, server.URL}} {
		query["iss"] = issuers
		r := httptest.NewRequestWithContext(t.Context(), http.MethodGet, cfg.RedirectURI+"&"+query.Encode(), nil)
		r.AddCookie(cookie)
		w := httptest.NewRecorder()
		if _, err := client.Callback(w, r); !errors.Is(err, web.ErrInvalidCallback) || w.Header().Get("Set-Cookie") != "" || exchanges.Load() != 0 {
			t.Fatal("invalid response issuer changed the transaction or reached the token endpoint")
		}
	}
	for _, malformed := range []url.Values{
		{"error": {"bad\x00code"}}, {"error": {"bad\u00e9code"}}, {"error": {"bad\"code"}}, {"error": {"bad\\code"}},
		{"error": {"access_denied"}, "error_description": {"bad\ndetail"}},
		{"error": {"access_denied"}, "error_uri": {"bad uri"}},
	} {
		malformed.Set("state", auth.Get("state"))
		malformed.Set("iss", server.URL)
		r := httptest.NewRequestWithContext(t.Context(), http.MethodGet, cfg.RedirectURI+"&"+malformed.Encode(), nil)
		r.AddCookie(cookie)
		w := httptest.NewRecorder()
		if result, err := client.Callback(w, r); !errors.Is(err, web.ErrInvalidCallback) || !reflect.ValueOf(result).IsZero() ||
			w.Header().Get("Set-Cookie") != "" || exchanges.Load() != 0 || len(store.pending) != 1 {
			t.Fatal("malformed callback error changed the transaction or reached the token endpoint")
		}
	}
	query.Set("iss", server.URL)
	query.Set("extension", "ok")
	for _, route := range []string{
		"/other?tenant=a%2fb&view=one&view=two&name=state",
		"/call%62ack?tenant=a%2fb&view=one&view=two&name=state",
		"/callback?tenant=a%2fb&view=one&view=two",
		"/callback?tenant=changed&view=one&view=two&name=state",
		"/callback?tenant=a%2fb&view=two&view=one&name=state",
		"/callback?tenant=a%2fb&view=one&view=two&view=extra&name=state",
	} {
		r := httptest.NewRequestWithContext(t.Context(), http.MethodGet, route+"&"+query.Encode(), nil)
		r.AddCookie(cookie)
		w := httptest.NewRecorder()
		if result, err := client.Callback(w, r); !errors.Is(err, web.ErrInvalidCallback) || !reflect.ValueOf(result).IsZero() ||
			w.Header().Get("Set-Cookie") != "" || exchanges.Load() != 0 || len(store.pending) != 1 {
			t.Fatal("mismatched callback location consumed or exchanged the authorization")
		}
	}
	// A reverse proxy may forward an origin-form request. The route and the
	// decoded fixed values identify the registered callback independently of Host.
	callback := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/callback?view=one&name=state&view=two&tenant=a%2Fb&"+query.Encode(), nil)
	callback.AddCookie(cookie)
	restarted, err := web.New(t.Context(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	restarted = restarted.WithTransactionStore(store, "1")
	identity, err := restarted.Callback(httptest.NewRecorder(), callback)
	want := web.Identity{Issuer: server.URL, Subject: "user-42", Name: "Ada", Email: "ada@example.org", Picture: "https://app.example/ada.jpg"}
	if err != nil || identity.Identity != want || identity.AppData.Value() != "private\xffdeep-link" {
		t.Fatalf("Callback returned %+v, %v; want %+v", identity, err, want)
	}
	if _, err := client.Callback(httptest.NewRecorder(), callback); !errors.Is(err, web.ErrInvalidCallback) {
		t.Fatalf("replayed callback returned %v", err)
	}
	if got := exchanges.Load(); got != 1 {
		t.Errorf("token endpoint received %d requests, want one", got)
	}
	if identity.IDTokenHint.Value() != idToken {
		t.Fatal("successful callback did not preserve the verified ID token")
	}
	checkLogoutRequest(t, restarted, cfg, endpoint, idToken, identity)
}
