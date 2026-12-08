package main

import (
	"bytes"
	"errors"
	"fmt"
	"log"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/zanelyn/zlynauth"
	"github.com/zanelyn/zlynauth/web"
)

func TestAccountMapConfiguration(t *testing.T) {
	const issuer = "https://issuer.example"
	for _, raw := range []string{
		"{}", `{"https://other.example":{"sub":"account"}}`, `{"https://issuer.example":{}}`,
		`{"https://issuer.example":{"sub":"private","sub":"other"}}`,
		`{"https://issuer.example":{"sub":"private"},"https://issuer.example":{"sub":"other"}}`,
	} {
		got, err := accountMap(raw, issuer)
		if err == nil || got != nil || strings.Contains(err.Error(), "private") {
			t.Fatal("ambiguous or incomplete account configuration accepted or exposed")
		}
	}
	got, err := accountMap(`{"https://issuer.example":{"sub":"account"},"other":{"sub":"other-account"}}`, issuer)
	if err != nil || got[issuer]["sub"] != "account" {
		t.Fatal("valid issuer-subject mapping rejected")
	}
}

func TestCallbackOperationalFailures(t *testing.T) {
	var events bytes.Buffer
	writer, flags := log.Writer(), log.Flags()
	log.SetOutput(&events)
	log.SetFlags(0)
	t.Cleanup(func() {
		log.SetOutput(writer)
		log.SetFlags(flags)
	})
	for _, tc := range []struct {
		err    error
		status int
		event  string
	}{
		{fmt.Errorf("sensitive upstream detail: %w", web.ErrClientAuthenticationRejected), http.StatusInternalServerError, "oidc_client_authentication_rejected\n"},
		{web.ErrProviderUnavailable, http.StatusServiceUnavailable, ""},
		{web.ErrTransactionStoreUnavailable, http.StatusServiceUnavailable, ""},
		{web.ErrInvalidCallback, http.StatusBadRequest, ""},
		{errors.New("sensitive upstream detail"), http.StatusInternalServerError, ""},
	} {
		events.Reset()
		app := &application{login: &fakeLogin{callbackError: tc.err}}
		w := httptest.NewRecorder()
		app.callback(w, httptest.NewRequestWithContext(t.Context(), http.MethodGet, callbackPath+"?code=private", nil))
		if w.Code != tc.status || w.Header().Get("Set-Cookie") != "" {
			t.Fatalf("callback HTTP status %d, want %d", w.Code, tc.status)
		}
		if events.String() != tc.event || (tc.status == http.StatusInternalServerError && w.Body.String() != "Sign-in unavailable\n") {
			t.Fatal("callback diagnostics or response contained unexpected details")
		}
	}
}

type sessionBrowser struct {
	app    *application
	login  *fakeLogin
	routes http.Handler
	cookie *http.Cookie
}

func newSessionBrowser(t *testing.T) *sessionBrowser {
	t.Helper()
	const issuer = "https://issuer.example"
	const clientID = "web-client"
	client, err := web.New(t.Context(), web.Config{
		Issuer: issuer, ClientID: clientID, ClientSecret: zlynauth.NewSecret("fixture"),
		RedirectURI: "https://app.example" + callbackPath, PostLogoutRedirectURI: "https://app.example" + logoutCallbackPath,
		HTTPClient: &http.Client{Transport: discoveryTransport{}},
	})
	if err != nil {
		t.Fatal(err)
	}
	login := &fakeLogin{Client: client, identity: web.Identity{Issuer: issuer, Subject: "alice"}}
	app := &application{
		login: login, clientID: clientID, accounts: map[string]map[string]string{issuer: {"alice": "alice", "bob": "bob"}},
		sessions: newSessionStore(),
	}
	return &sessionBrowser{app: app, login: login, routes: app.routes()}
}

func (b *sessionBrowser) get(t *testing.T, path, cookie string) *httptest.ResponseRecorder {
	t.Helper()
	r := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "https://app.example"+path, nil)
	return b.serve(r, cookie)
}

func (b *sessionBrowser) serve(r *http.Request, cookie string) *httptest.ResponseRecorder {
	if cookie != "" {
		r.Header.Set("Cookie", sessionCookie+"="+cookie)
	}
	if b.cookie != nil {
		r.AddCookie(b.cookie)
	}
	w := httptest.NewRecorder()
	b.routes.ServeHTTP(w, r)
	for _, cookie := range (&http.Response{Header: w.Header()}).Cookies() {
		if cookie.Name == browserCookie {
			b.cookie = cookie
		}
	}
	return w
}

func (b *sessionBrowser) begin(t *testing.T, path, cookie string) string {
	t.Helper()
	w := b.get(t, path, cookie)
	if w.Code != http.StatusFound || (cookie != "" && strings.Contains(b.login.appData, cookie)) {
		t.Fatal("Begin changed or exposed the application cookie")
	}
	for _, set := range (&http.Response{Header: w.Header()}).Cookies() {
		if set.Name == sessionCookie || set.Value == "" || !set.Secure || !set.HttpOnly ||
			set.Path != "/" || set.SameSite != http.SameSiteLaxMode || strings.Contains(b.login.appData, set.Value) {
			t.Fatal("Begin did not issue a secure browser cookie independent of the application session")
		}
	}
	return b.login.appData
}

func (b *sessionBrowser) callback(t *testing.T, attempt, cookie, account string, status int) *httptest.ResponseRecorder {
	t.Helper()
	b.login.appData = attempt
	b.login.identity.Subject = account
	w := b.get(t, callbackPath, cookie)
	if w.Code != status {
		t.Fatalf("callback returned %d, want %d", w.Code, status)
	}
	if status == http.StatusConflict && (w.Header().Get("Set-Cookie") != "" || w.Header().Get("Location") != "") {
		t.Fatal("conflict changed the application cookie or redirected")
	}
	return w
}

func (b *sessionBrowser) logout(t *testing.T, cookie string) {
	t.Helper()
	csrf := b.app.sessions.load(cookie).logoutCSRF
	body := url.Values{"csrf": {csrf}, "scope": {"local"}}.Encode()
	r := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "https://app.example/logout", strings.NewReader(body))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	w := b.serve(r, cookie)
	if w.Code != http.StatusSeeOther || w.Header().Get("Location") != sessionChangedURL {
		t.Fatal("logout failed")
	}
}

func issuedSession(t *testing.T, w *httptest.ResponseRecorder) string {
	t.Helper()
	cookies := (&http.Response{Header: w.Header()}).Cookies()
	if len(cookies) != 1 || cookies[0].Name != sessionCookie || cookies[0].Value == "" {
		t.Fatal("callback did not issue one application session")
	}
	return cookies[0].Value
}

func TestFreshSignInAfterLostResponses(t *testing.T) {
	b := newSessionBrowser(t)
	first := b.begin(t, "/login", "")
	original := issuedSession(t, b.callback(t, first, "", "alice", http.StatusSeeOther))
	switchAccount := b.begin(t, "/switch-account", original)
	previous := issuedSession(t, b.callback(t, switchAccount, original, "bob", http.StatusSeeOther)) // response lost
	b.callback(t, switchAccount, original, "alice", http.StatusConflict)

	// The browser keeps presenting its original cookie even if the first
	// recovery response is also lost. Each fresh Begin opens a new batch.
	oldAttempt := switchAccount
	for range 2 {
		attempt := b.begin(t, "/login/projects", original)
		sibling := b.begin(t, "/login/settings", original)
		b.callback(t, oldAttempt, original, "alice", http.StatusConflict)
		w := b.callback(t, attempt, original, "bob", http.StatusSeeOther)
		replacement := issuedSession(t, w)
		if replacement == original || replacement == previous || b.app.sessions.load(original).account != "" ||
			b.app.sessions.load(previous).account != "" || b.app.sessions.load(replacement).account != "bob" ||
			w.Header().Get("Location") != "/projects#session-changed" {
			t.Fatal("fresh sign-in did not restore the account and destination with a new bearer")
		}
		b.callback(t, sibling, replacement, "alice", http.StatusConflict)
		b.callback(t, sibling, original, "alice", http.StatusConflict)
		oldAttempt = sibling
		previous = replacement
	}
}

func TestRecoveryCannotReviveRetiredReplacement(t *testing.T) {
	for _, action := range []string{"rotate", "logout"} {
		t.Run(action, func(t *testing.T) {
			b := newSessionBrowser(t)
			first := b.begin(t, "/login", "")
			old := issuedSession(t, b.callback(t, first, "", "alice", http.StatusSeeOther))
			switchAccount := b.begin(t, "/switch-account", old)
			replacement := issuedSession(t, b.callback(t, switchAccount, old, "bob", http.StatusSeeOther))
			delayed := b.begin(t, "/login/projects", old)
			var current string
			if action == "rotate" {
				attempt := b.begin(t, "/switch-account", replacement)
				current = issuedSession(t, b.callback(t, attempt, replacement, "alice", http.StatusSeeOther))
			} else {
				b.logout(t, replacement)
			}
			b.callback(t, delayed, old, "bob", http.StatusConflict)
			if current == "" && len(b.app.sessions.bearers) != 0 ||
				current != "" && (len(b.app.sessions.bearers) != 1 || b.app.sessions.load(current).account != "alice") {
				t.Fatal("a delayed recovery changed the current sessions")
			}
		})
	}
}

func TestDelayedLiveCallbackAfterSessionChange(t *testing.T) {
	b := newSessionBrowser(t)
	first := b.begin(t, "/login", "")
	alice := issuedSession(t, b.callback(t, first, "", "alice", http.StatusSeeOther))
	delayed := b.begin(t, "/switch-account", alice)
	winner := b.begin(t, "/switch-account", alice)
	bob := issuedSession(t, b.callback(t, winner, alice, "bob", http.StatusSeeOther))
	b.callback(t, delayed, bob, "alice", http.StatusConflict)
	b.callback(t, delayed, alice, "alice", http.StatusConflict)
	if b.app.sessions.load(bob).account != "bob" {
		t.Fatal("delayed callback replaced the admitted account")
	}

	delayed = b.begin(t, "/switch-account", bob)
	b.logout(t, bob)
	b.callback(t, delayed, "", "alice", http.StatusConflict)
	b.callback(t, delayed, bob, "alice", http.StatusConflict)
	if len(b.app.sessions.bearers) != 0 {
		t.Fatal("delayed callback recreated the signed-out session")
	}
}

func TestFreshSignInAfterRestart(t *testing.T) {
	before := newSessionBrowser(t)
	first := before.begin(t, "/login", "")
	stale := issuedSession(t, before.callback(t, first, "", "alice", http.StatusSeeOther))
	after := newSessionBrowser(t)
	after.callback(t, first, stale, "alice", http.StatusConflict)
	attempt := after.begin(t, "/login/settings", stale)
	w := after.callback(t, attempt, stale, "alice", http.StatusSeeOther)
	if get := after.app.sessions.load(issuedSession(t, w)); get.account != "alice" ||
		w.Header().Get("Location") != "/settings#session-changed" {
		t.Fatal("fresh sign-in after restart lost the account or destination")
	}
}

func TestAnonymousTabsFinishInReverseOrder(t *testing.T) {
	b := newSessionBrowser(t)
	projects := b.begin(t, "/login/projects", "")
	settings := b.begin(t, "/login/settings", "")
	first := b.callback(t, settings, "", "bob", http.StatusSeeOther)
	bob := issuedSession(t, first)
	second := b.callback(t, projects, bob, "bob", http.StatusSeeOther)
	if first.Header().Get("Location") != "/settings#session-changed" ||
		second.Header().Get("Location") != "/projects#session-changed" || second.Header().Get("Set-Cookie") != "" {
		t.Fatal("anonymous tabs did not return to their own pages with the admitted session")
	}
	b.callback(t, projects, bob, "alice", http.StatusConflict)
	if b.app.sessions.load(bob).account != "bob" {
		t.Fatal("an anonymous callback replaced the signed-in account")
	}
}

func TestSignOutInvalidatesPendingAnonymousSignIns(t *testing.T) {
	b := newSessionBrowser(t)
	other := &sessionBrowser{app: b.app, login: b.login, routes: b.routes}
	delayed := b.begin(t, "/login/projects", "")
	winner := b.begin(t, "/login/settings", "")
	otherAttempt := other.begin(t, "/login", "")
	b.callback(t, otherAttempt, "", "alice", http.StatusConflict)
	bob := issuedSession(t, b.callback(t, winner, "", "bob", http.StatusSeeOther))
	withoutBinding := &sessionBrowser{app: b.app, routes: b.routes}
	withoutBinding.logout(t, bob)

	b.callback(t, delayed, "", "bob", http.StatusConflict)
	b.callback(t, delayed, bob, "bob", http.StatusConflict)
	if len(b.app.sessions.bearers) != 0 {
		t.Fatal("an old anonymous callback restored the signed-out session")
	}

	fresh := b.begin(t, "/login/settings", "")
	current := issuedSession(t, b.callback(t, fresh, "", "bob", http.StatusSeeOther))
	b.callback(t, delayed, current, "bob", http.StatusConflict)
	independent := issuedSession(t, other.callback(t, otherAttempt, "", "alice", http.StatusSeeOther))
	if b.app.sessions.load(current).account != "bob" || b.app.sessions.load(independent).account != "alice" {
		t.Fatal("fresh sign-in or the separate browser's pending sign-in was lost")
	}
}

func TestIdleExpiryReleasesSessionAndBrowser(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		b := newSessionBrowser(t)
		attempt := b.begin(t, "/login", "")
		bearer := issuedSession(t, b.callback(t, attempt, "", "alice", http.StatusSeeOther))
		time.Sleep(sessionLifetime)
		synctest.Wait()
		if b.app.sessions.load(bearer).account != "" || len(b.app.sessions.bearers) != 0 || len(b.app.sessions.browsers) != 0 {
			t.Fatal("idle expiry retained an authenticated session or browser binding")
		}
		b.callback(t, attempt, bearer, "alice", http.StatusConflict)
	})
}

func TestFreshAnonymousSignInReplacesLostBearer(t *testing.T) {
	b := newSessionBrowser(t)
	first := b.begin(t, "/login", "")
	alice := issuedSession(t, b.callback(t, first, "", "alice", http.StatusSeeOther))
	b.callback(t, first, "", "alice", http.StatusConflict)
	// The browser received neither Alice's cookie nor the replacement below.
	fresh := b.begin(t, "/login/projects", "")
	sibling := b.begin(t, "/login/settings", "")
	bob := issuedSession(t, b.callback(t, fresh, "", "bob", http.StatusSeeOther))
	if b.app.sessions.load(alice).account != "" || b.app.sessions.load(bob).account != "bob" {
		t.Fatal("switch committed without retiring the undelivered Alice bearer")
	}
	b.callback(t, sibling, bob, "bob", http.StatusConflict)
	b.callback(t, first, bob, "bob", http.StatusConflict)
	next := issuedSession(t, b.callback(t, b.begin(t, "/login", ""), "", "bob", http.StatusSeeOther))
	if b.app.sessions.load(alice).account != "" || b.app.sessions.load(bob).account != "" ||
		b.app.sessions.load(next).account != "bob" || len(b.app.sessions.bearers) != 1 {
		t.Fatal("fresh sign-in failed to replace both undelivered bearers")
	}
}
