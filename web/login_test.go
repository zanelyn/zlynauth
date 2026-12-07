package web_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"reflect"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/zanelyn/zlynauth"
	"github.com/zanelyn/zlynauth/web"
)

const callbackURL = "https://app.example/callback"

func discover(t *testing.T, responseIssuer bool) (*web.Client, string) {
	t.Helper()
	cfg := discoveryConfig(t, responseIssuer)
	client, err := web.New(t.Context(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	return client, cfg.Issuer
}

func discoveryConfig(t *testing.T, responseIssuer bool) web.Config {
	t.Helper()
	return discoveryConfigWithOptions(t, discoveryOptions{responseIssuer: json.RawMessage(strconv.FormatBool(responseIssuer))})
}

type discoveryOptions struct {
	responseIssuer        json.RawMessage
	requiresPAR           json.RawMessage
	requiresSignedRequest json.RawMessage
	authorizationEndpoint string
}

func discoveryConfigWithOptions(t *testing.T, options discoveryOptions) web.Config {
	t.Helper()
	var issuer string
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/realm/.well-known/openid-configuration" {
			t.Errorf("unexpected provider request to %s", r.URL.Path)
			w.WriteHeader(http.StatusNotFound)
			return
		}
		authorization := options.authorizationEndpoint
		if authorization == "" {
			authorization = issuer + "/authorize"
		}
		metadata := struct {
			Issuer                string          `json:"issuer"`
			Authorize             string          `json:"authorization_endpoint"`
			Token                 string          `json:"token_endpoint"`
			Keys                  string          `json:"jwks_uri"`
			ResponseTypes         []string        `json:"response_types_supported"`
			PKCE                  []string        `json:"code_challenge_methods_supported"`
			Algorithms            []string        `json:"id_token_signing_alg_values_supported"`
			ResponseIssuer        json.RawMessage `json:"authorization_response_iss_parameter_supported,omitempty"`
			RequiresPAR           json.RawMessage `json:"require_pushed_authorization_requests,omitempty"`
			RequiresSignedRequest json.RawMessage `json:"require_signed_request_object,omitempty"`
		}{
			Issuer: issuer, Authorize: authorization, Token: issuer + "/token", Keys: issuer + "/keys",
			ResponseTypes: []string{"code"}, PKCE: []string{"S256"}, Algorithms: []string{"RS256"},
			ResponseIssuer: options.responseIssuer, RequiresPAR: options.requiresPAR,
			RequiresSignedRequest: options.requiresSignedRequest,
		}
		w.Header().Set("Content-Type", "application/json")
		if err := json.NewEncoder(w).Encode(metadata); err != nil {
			t.Error(err)
		}
	}))
	issuer = "https://" + server.Listener.Addr().String() + "/realm"
	server.StartTLS()
	t.Cleanup(server.Close)
	return web.Config{
		Issuer: issuer, ClientID: "web", ClientSecret: zlynauth.NewSecret("fixture"), RedirectURI: callbackURL,
		HTTPClient: server.Client(),
	}
}

func TestDiscoveryResponseIssuerMetadata(t *testing.T) {
	for _, value := range []string{`null`, `"true"`, `1`, `[]`, `{}`} {
		t.Run(value, func(t *testing.T) {
			cfg := discoveryConfigWithOptions(t, discoveryOptions{responseIssuer: json.RawMessage(value)})
			client, err := web.New(t.Context(), cfg)
			if client != nil || err == nil || err.Error() != "invalid OIDC discovery metadata" {
				t.Fatalf("New returned a client or unexpected error: %v", err)
			}
		})
	}
	t.Run("omitted", func(t *testing.T) {
		cfg := discoveryConfigWithOptions(t, discoveryOptions{})
		client, err := web.New(t.Context(), cfg)
		if err != nil {
			t.Fatal(err)
		}
		state, cookie := start(t, client)
		q := url.Values{"state": {state}, "error": {"access_denied"}}
		if err := finish(t.Context(), client, q, cookie); !errors.Is(err, web.ErrAccessDenied) {
			t.Fatalf("callback returned %v, want ErrAccessDenied", err)
		}
	})
}

func TestDiscoveryPushedAuthorizationRequirement(t *testing.T) {
	for _, tc := range []struct {
		name, value, wantError string
	}{
		{"omitted", "", ""},
		{"optional", "false", ""},
		{"required", "true", "OIDC issuer does not support this client registration"},
		{"null", "null", "invalid OIDC discovery metadata"},
		{"string", `"false"`, "invalid OIDC discovery metadata"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := discoveryConfigWithOptions(t, discoveryOptions{requiresPAR: json.RawMessage(tc.value)})
			client, err := web.New(t.Context(), cfg)
			if tc.wantError != "" {
				if client != nil || err == nil || err.Error() != tc.wantError {
					t.Fatalf("New returned client %v, error %v, want %q", client != nil, err, tc.wantError)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			start(t, client)
		})
	}
}

func TestDiscoverySignedRequestObjectRequirement(t *testing.T) {
	for _, tc := range []struct {
		name, value, wantError string
	}{
		{"omitted", "", ""},
		{"optional", "false", ""},
		{"required", "true", "OIDC issuer does not support this client registration"},
		{"null", "null", "invalid OIDC discovery metadata"},
		{"string", `"false"`, "invalid OIDC discovery metadata"},
		{"number", "0", "invalid OIDC discovery metadata"},
		{"array", "[]", "invalid OIDC discovery metadata"},
		{"object", "{}", "invalid OIDC discovery metadata"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := discoveryConfigWithOptions(t, discoveryOptions{requiresSignedRequest: json.RawMessage(tc.value)})
			client, err := web.New(t.Context(), cfg)
			if tc.wantError != "" {
				if client != nil || err == nil || err.Error() != tc.wantError {
					t.Fatalf("New returned client %t, error %v, want %q", client != nil, err, tc.wantError)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			start(t, client)
		})
	}
}

func TestDiscoveryRejectsOutOfRangeAuthorizationPort(t *testing.T) {
	cfg := discoveryConfigWithOptions(t, discoveryOptions{authorizationEndpoint: "https://issuer.example:65536/authorize"})
	client, err := web.New(t.Context(), cfg)
	if client != nil || err == nil || err.Error() != "invalid OIDC endpoint" {
		t.Fatalf("New returned client %t and error %v, want invalid OIDC endpoint", client != nil, err)
	}
}

func TestRegistrationRejectsInvalidScopes(t *testing.T) {
	cfg := discoveryConfig(t, false)
	for _, scopes := range [][]string{{}, {"openid", "profile email"}} {
		cfg.Scopes = scopes
		if _, err := web.New(t.Context(), cfg); err == nil {
			t.Fatalf("accepted invalid scopes %q", scopes)
		}
	}
}

func TestRegistrationCredentialSyntax(t *testing.T) {
	issuer := &callbackIssuer{t: t, alg: zlynauth.RS256, offline: true}
	for _, invalid := range []string{"", "bad\x00value", "bad\x1fvalue", "bad\x7fvalue", "bad\u00e9value"} {
		for _, credential := range []string{"ID", "secret"} {
			cfg := issuer.config()
			if credential == "ID" {
				cfg.ClientID = invalid
			} else {
				cfg.ClientSecret = zlynauth.NewSecret(invalid)
			}
			if client, err := web.New(t.Context(), cfg); err == nil || client != nil || invalid != "" && strings.Contains(err.Error(), invalid) {
				t.Fatal("invalid client", credential, "was accepted or exposed")
			}
		}
	}
	issuer.offline = false
	cfg := issuer.config()
	cfg.ClientID = " id+%:~ "
	cfg.ClientSecret = zlynauth.NewSecret(" secret+%:~ ")
	if _, err := web.New(t.Context(), cfg); err != nil {
		t.Fatal("printable registration rejected", err)
	}
}

func TestRegistrationRejectsInvalidCallbackQuery(t *testing.T) {
	cfg := discoveryConfig(t, false)
	for _, query := range []string{
		"code=x", "state", "error=", "error_description=x", "error_uri=x", "iss=x",
		"tenant=west&%73tate=x", "tenant=%", "tenant=a;b",
	} {
		t.Run(query, func(t *testing.T) {
			reg := cfg
			reg.RedirectURI = callbackURL + "?" + query
			if _, err := web.New(t.Context(), reg); err == nil {
				t.Fatal("accepted a callback URI with a conflicting or malformed query")
			}
		})
	}
}

func start(t *testing.T, client *web.Client) (string, *http.Cookie) {
	t.Helper()
	q, cookie := startAuthorization(t, client)
	return q.Get("state"), cookie
}

func startAuthorization(t *testing.T, client *web.Client, cookies ...*http.Cookie) (url.Values, *http.Cookie) {
	t.Helper()
	w := httptest.NewRecorder()
	r := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "https://app.example/start", nil)
	for _, cookie := range cookies {
		r.AddCookie(cookie)
	}
	err := client.Begin(w, r, web.LoginOptions{SelectAccount: true})
	if err != nil {
		t.Fatal(err)
	}
	res := w.Result()
	t.Cleanup(func() {
		if err := res.Body.Close(); err != nil {
			t.Error(err)
		}
	})
	location, err := res.Location()
	if err != nil {
		t.Fatal(err)
	}
	q := location.Query()
	if w.Code != http.StatusFound || q.Get("prompt") != "select_account" || q.Get("redirect_uri") != callbackURL ||
		q.Get("scope") != "openid" || q.Get("state") == "" || q.Get("nonce") == "" ||
		q.Get("code_challenge_method") != "S256" || len(q.Get("code_challenge")) != 43 || len(res.Cookies()) != 1 {
		t.Fatal("incomplete browser authorization request")
	}
	return q, res.Cookies()[0]
}

func finish(ctx context.Context, client *web.Client, q url.Values, cookie *http.Cookie) error {
	r := httptest.NewRequestWithContext(ctx, http.MethodGet, callbackURL+"?"+q.Encode(), nil)
	r.AddCookie(cookie)
	_, err := client.Callback(httptest.NewRecorder(), r)
	return err
}

func TestCallbackParametersAndIssuerDeclaration(t *testing.T) {
	for _, tc := range []struct {
		name     string
		declared bool
		params   url.Values
		want     error
	}{
		{"declined with issuer", true, url.Values{"iss": {"issuer"}, "error": {"access_denied"}}, web.ErrAccessDenied},
		{"declined without declared issuer", true, url.Values{"error": {"access_denied"}}, web.ErrInvalidCallback},
		{"successful response missing issuer", true, url.Values{"code": {"fixture"}}, web.ErrInvalidCallback},
		{"unexpected issuer on error", false, url.Values{"iss": {"issuer"}, "error": {"access_denied"}}, web.ErrInvalidCallback},
		{"unexpected issuer on success", false, url.Values{"iss": {"issuer"}, "code": {"fixture"}}, web.ErrInvalidCallback},
		{"incorrect issuer", true, url.Values{"iss": {"https://other.example"}, "code": {"fixture"}}, web.ErrInvalidCallback},
		{"blank issuer", true, url.Values{"iss": {""}, "error": {"access_denied"}}, web.ErrInvalidCallback},
		{"undeclared blank issuer", false, url.Values{"iss": {""}, "error": {"access_denied"}}, web.ErrInvalidCallback},
		{"ordinary decline", false, url.Values{"error": {"access_denied"}}, web.ErrAccessDenied},
	} {
		t.Run(tc.name, func(t *testing.T) {
			client, issuer := discover(t, tc.declared)
			state, cookie := start(t, client)
			q := tc.params
			q.Set("state", state)
			if q.Get("iss") == "issuer" {
				q.Set("iss", issuer)
			}
			if err := finish(t.Context(), client, q, cookie); !errors.Is(err, tc.want) {
				t.Fatalf("callback returned %v, want %v", err, tc.want)
			}
			retry := url.Values{"state": {state}, "error": {"access_denied"}}
			if tc.declared {
				retry.Set("iss", issuer)
			}
			wantRetry := web.ErrInvalidCallback
			if errors.Is(tc.want, web.ErrInvalidCallback) {
				wantRetry = web.ErrAccessDenied
			}
			if err := finish(t.Context(), client, retry, cookie); !errors.Is(err, wantRetry) {
				t.Fatalf("valid callback after %s returned %v, want %v", tc.name, err, wantRetry)
			}
		})
	}
}

func TestUnmatchedAndMalformedCallbacksPreserveTransaction(t *testing.T) {
	client, issuer := discover(t, true)
	state, cookie := start(t, client)
	for _, q := range []url.Values{
		{}, {"code": {""}}, {"error": {""}}, {"code": {"a"}, "error": {"access_denied"}},
		{"code": {"bad\x1f"}}, {"code": {"bad\x7f"}}, {"code": {"茅"}},
		{"code": {"a", "b"}}, {"error": {"access_denied", "access_denied"}},
		{"error": {"access_denied"}, "error_description": {"a", "b"}},
		{"code": {"a"}, "iss": {issuer, issuer}}, {"code": {"a"}, "state": {state, state}},
		{"code": {"a"}, "state": {"another-attempt"}},
	} {
		if !q.Has("state") {
			q.Set("state", state)
		}
		if !q.Has("iss") {
			q.Set("iss", issuer)
		}
		r := httptest.NewRequestWithContext(t.Context(), http.MethodGet, callbackURL+"?"+q.Encode(), nil)
		r.AddCookie(cookie)
		w := httptest.NewRecorder()
		if _, err := client.Callback(w, r); !errors.Is(err, web.ErrInvalidCallback) || w.Header().Get("Set-Cookie") != "" {
			t.Fatal("rejected callback was accepted or changed the browser binding")
		}
	}
	q := url.Values{"state": {state}, "iss": {issuer}, "error": {"access_denied"}}
	if err := finish(t.Context(), client, q, cookie); !errors.Is(err, web.ErrAccessDenied) {
		t.Fatalf("valid response after malformed callbacks returned %v", err)
	}
}

func TestReplacingIssuerRetiresPendingSignIn(t *testing.T) {
	first, issuer := discover(t, true)
	state, cookie := start(t, first)
	second, _ := discover(t, true)
	q := url.Values{"state": {state}, "iss": {issuer}, "error": {"access_denied"}}
	if err := finish(t.Context(), second, q, cookie); !errors.Is(err, web.ErrInvalidCallback) {
		t.Fatalf("replacement accepted old transaction: %v", err)
	}
}

func TestSharedStoreKeepsRegistrationsSeparate(t *testing.T) {
	base := discoveryConfig(t, false)
	store := &sharedStore{pending: make(map[web.TransactionKey]sharedRecord)}
	first, err := web.New(t.Context(), base)
	if err != nil {
		t.Fatal(err)
	}
	first = first.WithTransactionStore(store, "")
	state, cookie := start(t, first)
	q := url.Values{"state": {state}, "error": {"access_denied"}}
	otherIssuer := discoveryConfig(t, false)
	otherClient, otherRedirect := base, base
	otherClient.ClientID = "another-client"
	otherRedirect.RedirectURI += "/another-callback"
	for _, cfg := range []web.Config{otherIssuer, otherClient, otherRedirect} {
		other, err := web.New(t.Context(), cfg)
		if err != nil {
			t.Fatal(err)
		}
		other = other.WithTransactionStore(store, "")
		w := httptest.NewRecorder()
		if err := other.Begin(w, httptest.NewRequestWithContext(t.Context(), http.MethodGet, callbackURL, nil), web.LoginOptions{}); err != nil {
			t.Fatal(err)
		}
		location, err := url.Parse(w.Header().Get("Location"))
		if err != nil {
			t.Fatal(err)
		}
		cookies := (&http.Response{Header: w.Header()}).Cookies()
		if len(cookies) != 1 {
			t.Fatal("missing binding cookie")
		}
		foreign := &http.Cookie{
			Name: strings.TrimSuffix(cookies[0].Name, location.Query().Get("state")) + state, Value: cookie.Value,
			Secure: true, HttpOnly: true, Path: "/", SameSite: http.SameSiteLaxMode,
		}
		if foreign.Name == cookie.Name {
			t.Fatal("registrations share browser cookie namespace")
		}
		if err := finish(t.Context(), other, q, foreign); !errors.Is(err, web.ErrInvalidCallback) {
			t.Fatalf("other registration accepted renamed cookie: %v", err)
		}
	}
	second, err := web.New(t.Context(), base)
	if err != nil {
		t.Fatal(err)
	}
	second = second.WithTransactionStore(store, "")
	results := make(chan error, 16)
	for i := range cap(results) {
		client := []*web.Client{first, second}[i%2]
		go func() { results <- finish(t.Context(), client, q, cookie) }()
	}
	var consumed int
	for range cap(results) {
		switch err := <-results; {
		case errors.Is(err, web.ErrAccessDenied):
			consumed++
		case errors.Is(err, web.ErrInvalidCallback):
		default:
			t.Fatalf("unexpected callback error: %v", err)
		}
	}
	if consumed != 1 {
		t.Fatalf("shared transaction consumed %d times", consumed)
	}
}

func TestRestoredIssuerStartsWithFreshBrowserCapacity(t *testing.T) {
	discovered, _ := discover(t, false)
	store := &sharedStore{pending: make(map[web.TransactionKey]sharedRecord)}
	old := discovered.WithTransactionStore(store, "1")
	r := httptest.NewRequestWithContext(t.Context(), http.MethodGet, callbackURL, nil)
	var oldState string
	var oldCookie *http.Cookie
	for range 8 {
		oldState, oldCookie = start(t, old)
		r.AddCookie(oldCookie)
	}
	restarted := discovered.WithTransactionStore(store, "1")
	if err := restarted.Begin(httptest.NewRecorder(), r, web.LoginOptions{}); !errors.Is(err, web.ErrTooManyTransactions) {
		t.Fatalf("same generation lost pending cookie limit: %v", err)
	}
	restored := discovered.WithTransactionStore(store, "3")
	w := httptest.NewRecorder()
	if err := restored.Begin(w, r, web.LoginOptions{}); err != nil {
		t.Fatalf("old trust generation blocked new sign-in: %v", err)
	}
	q := url.Values{"state": {oldState}, "error": {"access_denied"}}
	if err := finish(t.Context(), restored, q, oldCookie); !errors.Is(err, web.ErrInvalidCallback) {
		t.Fatalf("old transaction accepted by restored issuer: %v", err)
	}
}

func TestReturnToBound(t *testing.T) {
	client, _ := discover(t, false)
	r := httptest.NewRequestWithContext(t.Context(), http.MethodGet, callbackURL, nil)
	w := httptest.NewRecorder()
	maximum := strings.Repeat("a", web.MaxReturnToBytes)
	if err := client.Begin(w, r, web.LoginOptions{ReturnTo: zlynauth.NewSecret(maximum + "x")}); !errors.Is(err, web.ErrReturnToTooLarge) || len(w.Header()) != 0 || w.Body.Len() != 0 || strings.Contains(err.Error(), maximum) {
		t.Fatal("oversized state created a response or leaked input")
	}
	if err := client.Begin(w, r, web.LoginOptions{ReturnTo: zlynauth.NewSecret(maximum)}); err != nil {
		t.Fatal("maximum state was rejected", err)
	}
}

func TestCallbackRejectsDamagedStoredVerifierBeforeExchange(t *testing.T) {
	client, _ := discover(t, false) // The provider fixture rejects every request after discovery.
	for _, tc := range []struct{ name, verifier string }{
		{"empty", ""},
		{"short", strings.Repeat("A", 42)},
		{"long", strings.Repeat("A", 44)},
		{"padded", strings.Repeat("A", 43) + "="},
		{"wrong alphabet", strings.Repeat("A", 42) + "+"},
		{"nonzero trailing bits", strings.Repeat("A", 42) + "B"},
		{"newline in 43 bytes", strings.Repeat("A", 21) + "\n" + strings.Repeat("A", 21)},
		{"carriage return in 43 bytes", strings.Repeat("A", 21) + "\r" + strings.Repeat("A", 21)},
		{"newline after valid verifier", strings.Repeat("A", 43) + "\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			store := &sharedStore{pending: make(map[web.TransactionKey]sharedRecord)}
			login := client.WithTransactionStore(store, "")
			state, cookie := start(t, login)
			for key, saved := range store.pending {
				var record map[string]any
				if err := json.Unmarshal(saved.data, &record); err != nil {
					t.Fatal(err)
				}
				record["Verifier"] = tc.verifier
				data, err := json.Marshal(record)
				if err != nil {
					t.Fatal(err)
				}
				saved.data = data
				store.pending[key] = saved
			}
			q := url.Values{"state": {state}, "code": {"accepted"}}
			r := httptest.NewRequestWithContext(t.Context(), http.MethodGet, callbackURL+"?"+q.Encode(), nil)
			r.AddCookie(cookie)
			result, err := login.Callback(httptest.NewRecorder(), r)
			if !errors.Is(err, web.ErrInvalidCallback) || !reflect.ValueOf(result).IsZero() {
				t.Fatalf("damaged verifier returned data or unexpected error: %v", err)
			}
		})
	}
}

func TestDamagedRecordConsumesOnlyItsOwnBinding(t *testing.T) {
	for _, tc := range []struct{ name, payload string }{
		{"invalid JSON", "private-broken-record"},
		{"unsupported version", `{"Version":99,"Nonce":"secret","Verifier":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA","RedirectURI":"https://app.example/callback"}`},
		{"wrong redirect URI", `{"Version":1,"Nonce":"secret","Verifier":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA","RedirectURI":"https://app.example/another-callback"}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			issuer := logoutIssuer(t)
			cfg := issuer.config()
			cfg.Scopes = nil
			client, err := web.New(t.Context(), cfg)
			if err != nil {
				t.Fatal(err)
			}
			store := &sharedStore{pending: make(map[web.TransactionKey]sharedRecord)}
			client = client.WithTransactionStore(store, "1")
			state, cookie := start(t, client)
			for key, saved := range store.pending {
				saved.data = []byte(tc.payload)
				store.pending[key] = saved
			}
			other, otherCookie := startAuthorization(t, client, cookie)
			if len(store.pending) != 2 {
				t.Fatal("browser attempts did not create separate records")
			}

			r := httptest.NewRequestWithContext(t.Context(), http.MethodGet, callbackURL+"?error=access_denied&state="+state, nil)
			r.AddCookie(cookie)
			r.AddCookie(otherCookie)
			w := httptest.NewRecorder()
			result, err := client.Callback(w, r)
			if !errors.Is(err, web.ErrInvalidCallback) || !reflect.ValueOf(result).IsZero() || strings.Contains(err.Error(), tc.payload) || len(store.pending) != 1 {
				t.Fatal("damaged record returned data or changed the wrong transaction")
			}
			deleted := (&http.Response{Header: w.Header()}).Cookies()
			if len(deleted) != 1 || deleted[0].Name != cookie.Name || deleted[0].Path != cookie.Path ||
				deleted[0].Domain != cookie.Domain || deleted[0].MaxAge >= 0 || deleted[0].Value != "" {
				t.Fatal("callback did not delete exactly the damaged record's binding")
			}

			issuer.nonce = other.Get("nonce")
			query := url.Values{"state": {other.Get("state")}, "code": {"accepted"}}
			if err := finish(t.Context(), client, query, otherCookie); err != nil || len(store.pending) != 0 {
				t.Fatal("the other tab could not finish sign-in", err)
			}
		})
	}
}

// cancelingStore models cancellation on either side of the atomic consume.
type cancelingStore struct {
	*sharedStore
	before, after func()
}

func (s *cancelingStore) Consume(ctx context.Context, key web.TransactionKey, now time.Time) ([]byte, error) {
	if s.before != nil {
		s.before()
	}
	record, err := s.sharedStore.Consume(ctx, key, now)
	if s.after != nil {
		s.after()
	}
	return record, err
}

func TestCallbackCancellationAtStoreCommit(t *testing.T) {
	discovered, _ := discover(t, false)
	for _, stage := range []string{"before store call", "before commit", "after commit"} {
		t.Run(stage, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			base := &sharedStore{pending: make(map[web.TransactionKey]sharedRecord)}
			store := &cancelingStore{sharedStore: base}
			switch stage {
			case "before store call":
				cancel()
				store.before = func() { t.Fatal("canceled callback reached the store") }
			case "before commit":
				store.before = cancel
			case "after commit":
				store.after = cancel
			}
			client := discovered.WithTransactionStore(store, "")
			state, cookie := start(t, client)
			q := url.Values{"error": {"access_denied"}, "state": {state}}
			r := httptest.NewRequestWithContext(ctx, http.MethodGet, callbackURL+"?"+q.Encode(), nil)
			r.AddCookie(cookie)
			w := httptest.NewRecorder()
			got, err := client.Callback(w, r)
			committed := stage == "after commit"
			if !errors.Is(err, context.Canceled) || !reflect.ValueOf(got).IsZero() || (w.Header().Get("Set-Cookie") != "") != committed {
				t.Fatal("wrong result or binding disposition on cancellation", err)
			}
			wantRetry := web.ErrAccessDenied
			if committed {
				wantRetry = web.ErrInvalidCallback
			}
			if err := finish(t.Context(), discovered.WithTransactionStore(base, ""), q, cookie); !errors.Is(err, wantRetry) {
				t.Fatalf("retry returned %v, want %v", err, wantRetry)
			}
		})
	}
}

func TestUnavailableStoreSanitizesErrorsAndAllowsRetry(t *testing.T) {
	client, _ := discover(t, false)
	const private = "private-driver-diagnostic"
	store := &sharedStore{pending: make(map[web.TransactionKey]sharedRecord)}
	client = client.WithTransactionStore(store, "")
	request := httptest.NewRequestWithContext(t.Context(), http.MethodGet, callbackURL, nil)
	w := httptest.NewRecorder()
	for _, failure := range []error{errors.New(private), context.Canceled, context.DeadlineExceeded} {
		store.fail = fmt.Errorf("%s: %w", private, failure)
		err := client.Begin(w, request, web.LoginOptions{})
		if !errors.Is(err, web.ErrTransactionStoreUnavailable) || strings.Contains(err.Error(), private) ||
			errors.Is(err, failure) || len(w.Header()) != 0 || len(store.pending) != 0 {
			t.Fatal("failed save exposed a driver error or started a sign-in")
		}
	}
	store.fail = nil
	state, cookie := start(t, client)
	query := url.Values{"error": {"access_denied"}, "state": {state}}
	store.fail = fmt.Errorf("%s: %w", private, context.DeadlineExceeded)
	err := finish(t.Context(), client, query, cookie)
	if !errors.Is(err, web.ErrTransactionStoreUnavailable) || strings.Contains(err.Error(), private) || errors.Is(err, context.DeadlineExceeded) {
		t.Fatal("failed consume exposed or misclassified a driver error")
	}
	store.fail = nil
	if err := finish(t.Context(), client, query, cookie); !errors.Is(err, web.ErrAccessDenied) {
		t.Fatal("store recovery lost the pending sign-in", err)
	}
}
