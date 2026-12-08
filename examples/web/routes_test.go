package main

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/zanelyn/zlynauth"
	"github.com/zanelyn/zlynauth/web"
)

type fakeLogin struct {
	*web.Client
	identity      web.Identity
	callbackError error
	selectAccount bool
	appData       string
	sid           string
	verifyLogout  func(*http.Request) (web.LogoutEvent, error)
}

type discoveryTransport struct{}

func (discoveryTransport) RoundTrip(*http.Request) (*http.Response, error) {
	const metadata = `{
		"issuer": "https://issuer.example",
		"authorization_endpoint": "https://issuer.example/authorize",
		"token_endpoint": "https://issuer.example/token",
		"jwks_uri": "https://issuer.example/keys",
		"response_types_supported": ["code"],
		"id_token_signing_alg_values_supported": ["RS256"],
		"code_challenge_methods_supported": ["S256"]
	}`
	return &http.Response{StatusCode: http.StatusOK, Header: http.Header{"Content-Type": {"application/json"}},
		Body: io.NopCloser(strings.NewReader(metadata))}, nil
}

func (f *fakeLogin) Begin(r *http.Request, options web.LoginOptions) (web.LoginRedirect, error) {
	f.selectAccount = options.SelectAccount
	f.appData = options.AppData.Value()
	return f.Client.Begin(r, options)
}

func (f *fakeLogin) Callback(http.ResponseWriter, *http.Request) (web.CallbackResult, error) {
	return web.CallbackResult{Identity: f.identity, SessionID: f.sid, AppData: zlynauth.NewSecret(f.appData)}, f.callbackError
}

func (f *fakeLogin) VerifyBackChannelLogout(r *http.Request) (web.LogoutEvent, error) {
	return f.verifyLogout(r)
}

func TestProviderLogoutLanding(t *testing.T) {
	b := newSessionBrowser(t)
	landing := b.get(t, logoutCallbackPath, "")
	if landing.Code != http.StatusSeeOther || landing.Header().Get("Location") != sessionChangedURL {
		t.Fatal("provider logout return did not reach the public landing page")
	}
	withState := b.get(t, logoutCallbackPath+"?state=unrequested", "")
	if withState.Code != http.StatusBadRequest || withState.Header().Get("Location") != "" || withState.Header().Get("Set-Cookie") != "" {
		t.Fatal("unexpected logout state was accepted or changed a cookie")
	}
}

func TestUncleanCallbackPathPreservesAttempt(t *testing.T) {
	b := newSessionBrowser(t)
	b.app.login = b.login.Client
	begun := b.get(t, "/login", "")
	location, err := url.Parse(begun.Header().Get("Location"))
	if err != nil || begun.Code != http.StatusFound {
		t.Fatal("could not start sign-in", err)
	}
	state := location.Query().Get("state")
	query := url.Values{"error": {"access_denied"}, "state": {state}}.Encode()
	send := func(target string) *httptest.ResponseRecorder {
		t.Helper()
		r := httptest.NewRequestWithContext(t.Context(), http.MethodGet, target, nil)
		for _, cookie := range (&http.Response{Header: begun.Header()}).Cookies() {
			r.AddCookie(cookie)
		}
		w := httptest.NewRecorder()
		b.routes.ServeHTTP(w, r)
		return w
	}
	for _, target := range []string{
		"/step/../callback?" + query, "//callback?code=example",
		"/./callback?%73tate=" + url.QueryEscape(state), "/step//callback?error=%zz",
		"/./callback?error_description=private", "/./callback?",
	} {
		if w := send(target); w.Code != http.StatusBadRequest || w.Header().Get("Location") != "" || w.Header().Get("Set-Cookie") != "" {
			t.Fatalf("unclean path returned %d, want 400 without a redirect or cookie change", w.Code)
		}
	}
	if w := send(callbackPath + "?" + query); w.Code != http.StatusSeeOther || w.Header().Get("Location") != "/?login=cancelled" {
		t.Fatal("the original callback could not complete after an unclean path")
	}
	if w := send(callbackPath + "?" + query); w.Code != http.StatusBadRequest {
		t.Fatal("the completed callback was accepted twice")
	}
}

func TestCallbackRequiresCompleteLoginSnapshot(t *testing.T) {
	b := newSessionBrowser(t)
	payload := b.begin(t, "/login", "")
	var fields map[string]json.RawMessage
	if err := json.Unmarshal([]byte(payload), &fields); err != nil {
		t.Fatal(err)
	}
	reject := func(encoded string) {
		t.Helper()
		w := b.callback(t, encoded, "", "alice", http.StatusBadRequest)
		if w.Header().Get("Set-Cookie") != "" || w.Header().Get("Location") != "" || len(b.app.sessions.bearers) != 0 {
			t.Fatal("malformed snapshot changed the session or redirected")
		}
	}
	for _, field := range []string{"route", "binding", "revision", "epoch"} {
		saved := fields[field]
		for _, missing := range []bool{true, false} {
			if missing {
				delete(fields, field)
			} else {
				fields[field] = json.RawMessage("null")
			}
			encoded, err := json.Marshal(fields)
			if err != nil {
				t.Fatal(err)
			}
			reject(string(encoded))
		}
		fields[field] = saved
	}
	reject(strings.TrimSuffix(payload, "}") + `,"epoch":0}`)
	reject(strings.TrimSuffix(payload, "}") + `,"extra":0}`)
	// The first home-page attempt legitimately has an empty route and zero counters.
	b.callback(t, payload, "", "alice", http.StatusSeeOther)
}

func TestBrowserSessions(t *testing.T) {
	b := newSessionBrowser(t)
	other := &sessionBrowser{app: b.app, login: b.login, routes: b.routes}
	serve := func(browser *sessionBrowser, r *http.Request, cookie string, status int) *httptest.ResponseRecorder {
		t.Helper()
		w := browser.serve(r, cookie)
		if w.Code != status {
			t.Fatalf("%s %s status = %d, want %d", r.Method, r.URL.Path, w.Code, status)
		}
		return w
	}
	get := func(browser *sessionBrowser, path, cookie string, status int) *httptest.ResponseRecorder {
		t.Helper()
		r := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "https://localhost"+path, nil)
		return serve(browser, r, cookie, status)
	}
	expectAccount := func(browser *sessionBrowser, cookie, account string) {
		t.Helper()
		page := get(browser, "/", cookie, http.StatusOK).Body.String()
		if !strings.Contains(page, account) {
			t.Fatalf("Home page missing %q", account)
		}
	}
	signIn := func(browser *sessionBrowser, previous string) string {
		t.Helper()
		if previous == "" {
			get(browser, "/login", "", http.StatusFound)
		}
		w := get(browser, callbackPath, previous, http.StatusSeeOther)
		if w.Header().Get("Location") != sessionChangedURL {
			t.Fatal("Successful sign-in did not signal the session change")
		}
		res := w.Result()
		defer func() {
			if err := res.Body.Close(); err != nil {
				t.Fatal(err)
			}
		}()
		cookies := res.Cookies()
		if len(cookies) != 1 || cookies[0].Name != sessionCookie || cookies[0].Value == "" || !cookies[0].Secure || !cookies[0].HttpOnly ||
			cookies[0].SameSite != http.SameSiteLaxMode || cookies[0].Path != "/" {
			t.Fatal("Callback did not set the secure application session cookie")
		}
		return cookies[0].Value
	}

	for _, view := range []string{"projects", "settings"} {
		get(b, "/login/"+view+"?next=https://outside.example", "", http.StatusFound)
		attempt, ok := parseAttempt(b.login.appData)
		if !ok || attempt.Route != view {
			t.Fatal("protected route did not remember its own destination")
		}
		res := get(b, callbackPath+"?next=https://outside.example", "", http.StatusSeeOther)
		if res.Header().Get("Location") != "/"+view+"#session-changed" {
			t.Fatal("callback did not restore the protected route")
		}
	}
	get(b, "/login", "", http.StatusFound)
	attempt, ok := parseAttempt(b.login.appData)
	if !ok {
		t.Fatal("invalid application data for sign-in")
	}
	attempt.Route = "unknown"
	unknownRoute, err := json.Marshal(attempt)
	if err != nil {
		t.Fatal(err)
	}
	for _, destination := range []string{string(unknownRoute), "https://outside.example"} {
		b.login.appData = destination
		count := len(b.app.sessions.bearers)
		bad := get(b, callbackPath, "", http.StatusBadRequest)
		if len(b.app.sessions.bearers) != count || bad.Header().Get("Set-Cookie") != "" || bad.Header().Get("Location") != "" {
			t.Fatal("unknown destination changed the session or redirected")
		}
	}
	first := signIn(b, "")
	second := signIn(other, "")
	expectAccount(b, first, "Local account: alice")
	get(b, "/switch-account", first, http.StatusFound)
	if !b.login.selectAccount {
		t.Fatal("Account switch did not request provider account selection")
	}
	b.login.callbackError = web.ErrAccessDenied
	cancelled := get(b, callbackPath, first, http.StatusSeeOther)
	if cancelled.Header().Get("Location") != "/?login=cancelled" || cancelled.Header().Get("Set-Cookie") != "" {
		t.Fatal("Cancelled sign-in did not keep the current session")
	}
	expectAccount(b, first, "Local account: alice")

	b.login.callbackError = nil
	identity := b.login.identity
	b.login.identity.Issuer = "https://different-issuer.example"
	get(b, callbackPath, first, http.StatusForbidden)
	expectAccount(b, first, "Local account: alice")

	b.login.identity = identity
	b.login.identity.Subject = "bob"
	switched := signIn(b, first)
	expectAccount(b, first, ">Sign in</a>")
	expectAccount(b, switched, "Local account: bob")
	expectAccount(other, second, "Local account: alice")

	get(b, "/logout", switched, http.StatusMethodNotAllowed)
	page := get(b, "/", switched, http.StatusOK).Body.String()
	csrf := b.app.sessions.load(switched).logoutCSRF
	if csrf == "" || !strings.Contains(page, `name="csrf" value="`+csrf+`"`) || strings.Contains(page, `value="provider"`) {
		t.Fatal("Signed-in page did not render a CSRF-protected local-only logout form")
	}
	post := func(origin, token, scope string, status int) *httptest.ResponseRecorder {
		t.Helper()
		body := url.Values{"csrf": {token}, "scope": {scope}}
		r := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "https://localhost/logout", strings.NewReader(body.Encode()))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		r.Header.Set("Origin", origin)
		return serve(b, r, switched, status)
	}
	post("https://other.example", csrf, "local", http.StatusForbidden)
	post("https://localhost", "", "local", http.StatusForbidden)
	post("https://localhost", b.app.sessions.load(second).logoutCSRF, "local", http.StatusForbidden)
	post("https://localhost", csrf, "unknown", http.StatusBadRequest)
	expectAccount(b, switched, "Local account: bob")
	logout := post("https://localhost", csrf, "local", http.StatusSeeOther)
	if logout.Header().Get("Location") != sessionChangedURL {
		t.Fatal("Successful sign-out did not signal the session change")
	}
	cookies := logout.Result().Cookies()
	if len(cookies) != 1 || cookies[0].Name != sessionCookie || cookies[0].MaxAge >= 0 {
		t.Fatal("Successful sign-out did not clear the browser's session cookie")
	}
	post("https://localhost", csrf, "local", http.StatusForbidden)
	expectAccount(b, switched, ">Sign in</a>")
	expectAccount(other, second, "Local account: alice")
}
