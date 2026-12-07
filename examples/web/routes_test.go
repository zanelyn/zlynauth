package main

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/zanelyn/zlynauth"
	"github.com/zanelyn/zlynauth/web"
)

type fakeLogin struct {
	identity      web.Identity
	callbackError error
	selectAccount bool
	returnTo      string
	sid           string
	verifyLogout  func(string) (web.LogoutEvent, error)
}

func (f *fakeLogin) Begin(w http.ResponseWriter, r *http.Request, options web.LoginOptions) error {
	f.selectAccount = options.SelectAccount
	f.returnTo = options.ReturnTo.Value()
	http.Redirect(w, r, "https://issuer.example/authorize", http.StatusFound)
	return nil
}

func (f *fakeLogin) Callback(http.ResponseWriter, *http.Request) (web.CallbackResult, error) {
	return web.CallbackResult{Identity: f.identity, SessionID: f.sid, ReturnTo: zlynauth.NewSecret(f.returnTo)}, f.callbackError
}

func (f *fakeLogin) VerifyLogoutToken(_ context.Context, raw string) (web.LogoutEvent, error) {
	return f.verifyLogout(raw)
}

func (*fakeLogin) CanSelectAccount() bool {
	return true
}

func (*fakeLogin) SupportsProviderLogout() bool {
	return false
}

func (*fakeLogin) PrepareLogout(web.LogoutOptions) (web.LogoutRequest, error) {
	panic("provider logout was prepared for an unsupported issuer")
}

func TestBrowserSessions(t *testing.T) {
	b := newSessionBrowser()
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
		if !strings.HasPrefix(b.login.returnTo, view+":") {
			t.Fatal("protected route did not remember its own destination")
		}
		res := get(b, callbackPath+"?next=https://outside.example", "", http.StatusSeeOther)
		if res.Header().Get("Location") != "/"+view+"#session-changed" {
			t.Fatal("callback did not restore the protected route")
		}
	}
	get(b, "/login", "", http.StatusFound)
	for _, destination := range []string{"unknown" + b.login.returnTo, "https://outside.example"} {
		b.login.returnTo = destination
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
