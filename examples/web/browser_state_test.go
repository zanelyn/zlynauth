package main

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"reflect"
	"testing"
	"testing/synctest"
	"time"

	"github.com/zanelyn/zlynauth"
	"github.com/zanelyn/zlynauth/web"
)

func TestFreshSignInReplacesOnlyItsOwnBrowsersBearer(t *testing.T) {
	a := newSessionBrowser(t)
	b := &sessionBrowser{app: a.app, login: a.login, routes: a.routes}
	old := issuedSession(t, a.callback(t, a.begin(t, "/login", ""), "", "alice", http.StatusSeeOther))
	current := issuedSession(t, a.callback(t, a.begin(t, "/login", old), old, "alice", http.StatusSeeOther))
	for range 2 {
		aAttempt := a.begin(t, "/login", old)
		bAttempt := b.begin(t, "/login", old)
		b.callback(t, aAttempt, old, "bob", http.StatusConflict)
		a.callback(t, bAttempt, old, "alice", http.StatusConflict)
		other := issuedSession(t, b.callback(t, bAttempt, old, "bob", http.StatusSeeOther))
		if a.app.sessions.load(current).account != "alice" {
			t.Fatal("recovery retired the other browser's session")
		}
		previous := current
		current = issuedSession(t, a.callback(t, aAttempt, old, "alice", http.StatusSeeOther))
		if a.app.sessions.load(previous).account != "" || a.app.sessions.load(other).account != "bob" {
			t.Fatal("recovery selected the wrong successor")
		}
	}
}

type failingLogin struct{ *fakeLogin }

func (*failingLogin) CanRequestAccountSelection() bool { return false }
func (*failingLogin) Begin(*http.Request, web.LoginOptions) (web.LoginRedirect, error) {
	return web.LoginRedirect{}, web.ErrTransactionStoreUnavailable
}

func TestEstablishedBeginReadsOnly(t *testing.T) {
	b := newSessionBrowser(t)
	b.app.login = &failingLogin{b.login}
	if w := b.get(t, "/switch-account", ""); w.Code != http.StatusBadRequest || len(b.app.sessions.browsers) != 0 {
		t.Fatal("unsupported account selection created a browser")
	}
	for range 2 {
		if w := b.get(t, "/login", ""); w.Code != http.StatusServiceUnavailable ||
			w.Header().Get("Set-Cookie") != "" || w.Header().Get("Location") != "" ||
			len(b.app.sessions.browsers) != 0 || len(b.app.sessions.bearers) != 0 {
			t.Fatal("failed first login published a cookie or retained a browser reservation")
		}
	}
	b.get(t, "/", "")
	if b.cookie == nil || len(b.app.sessions.browsers) != 0 {
		t.Fatal("anonymous page failed to issue a stateless browser binding")
	}
	if w := b.get(t, "/login", ""); w.Code != http.StatusServiceUnavailable ||
		w.Header().Get("Set-Cookie") != "" || len(b.app.sessions.browsers) != 0 {
		t.Fatal("failed first login retained a record for the page cookie")
	}
	b.app.login = b.login
	b.begin(t, "/login", "")
	state := b.app.sessions.browsers[sessionDigest(b.cookie.Value)]
	before := *state
	b.app.login = &failingLogin{b.login}
	for _, presented := range []string{"", "expired"} {
		if w := b.get(t, "/login", presented); w.Code != http.StatusServiceUnavailable || w.Header().Get("Set-Cookie") != "" {
			t.Fatal("failed Begin reset the binding")
		}
	}
	b.app.login = b.login
	b.begin(t, "/login", "expired")
	if !reflect.DeepEqual(*state, before) || len(b.app.sessions.browsers) != 1 || len(b.app.sessions.bearers) != 0 {
		t.Fatal("established Begin changed the record or allocated a session")
	}
}

type beginCall struct {
	data  string
	reply chan error
}

type controlledLogin struct {
	*fakeLogin
	calls chan beginCall
}

func (l *controlledLogin) Begin(r *http.Request, opts web.LoginOptions) (web.LoginRedirect, error) {
	call := beginCall{data: opts.AppData.Value(), reply: make(chan error)}
	l.calls <- call
	if err := <-call.reply; err != nil {
		return web.LoginRedirect{}, err
	}
	return l.Client.Begin(r, opts)
}

func TestConcurrentFirstSignInsSharePageBinding(t *testing.T) {
	for _, tc := range []struct {
		name          string
		first, second error
	}{
		{"both succeed", nil, nil},
		{"first fails", web.ErrTransactionStoreUnavailable, nil},
		{"second fails", nil, web.ErrTransactionStoreUnavailable},
		{"both fail", web.ErrTransactionStoreUnavailable, web.ErrTransactionStoreUnavailable},
	} {
		t.Run(tc.name, func(t *testing.T) {
			b := newSessionBrowser(t)
			b.get(t, "/", "")
			login := &controlledLogin{fakeLogin: b.login, calls: make(chan beginCall)}
			b.app.login = login
			start := func(path string) (beginCall, <-chan *httptest.ResponseRecorder) {
				req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, path, nil)
				req.AddCookie(b.cookie)
				done := make(chan *httptest.ResponseRecorder, 1)
				go func() {
					w := httptest.NewRecorder()
					b.routes.ServeHTTP(w, req)
					done <- w
				}()
				select {
				case call := <-login.calls:
					return call, done
				case w := <-done:
					t.Fatalf("sign-in returned HTTP %d before Begin", w.Code)
				}
				return beginCall{}, nil
			}
			first, one := start("/login/projects")
			second, two := start("/login/settings")
			a, validA := parseAttempt(first.data)
			z, validZ := parseAttempt(second.data)
			if !validA || !validZ || a.Binding != sessionDigest(b.cookie.Value) || z.Binding != a.Binding ||
				a.Revision != z.Revision || len(b.app.sessions.browsers) != 1 {
				t.Fatal("overlapping sign-ins did not share their page's record")
			}
			finish := func(call beginCall, done <-chan *httptest.ResponseRecorder, err error) {
				call.reply <- err
				w := <-done
				if err == nil && w.Code != http.StatusFound || err != nil && w.Code != http.StatusServiceUnavailable {
					t.Fatalf("unexpected sign-in response %d", w.Code)
				}
				for _, c := range (&http.Response{Header: w.Header()}).Cookies() {
					if c.Name == browserCookie {
						t.Fatal("sign-in replaced the shared page binding")
					}
				}
			}
			finish(first, one, tc.first)
			if len(b.app.sessions.browsers) != 1 {
				t.Fatal("first completion discarded the other tab's reservation")
			}
			finish(second, two, tc.second)
			if tc.first != nil && tc.second != nil {
				if len(b.app.sessions.browsers) != 0 {
					t.Fatal("all sign-ins failed but the reservation remained")
				}
				return
			}
			winner := first
			if tc.first != nil {
				winner = second
			}
			id := issuedSession(t, b.callback(t, winner.data, "", "alice", http.StatusSeeOther))
			if tc.first == nil && tc.second == nil {
				sibling := b.callback(t, second.data, id, "alice", http.StatusSeeOther)
				if sibling.Header().Get("Location") != "/settings#session-changed" || sibling.Header().Get("Set-Cookie") != "" {
					t.Fatal("sibling changed the session or lost its destination")
				}
			}
		})
	}
}

func TestPageBindingClaimWindow(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		b := newSessionBrowser(t)
		b.get(t, "/", "")
		original := b.cookie.Value
		req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/", nil)
		req.Header.Set("Cookie", browserCookie+"="+original+"changed")
		w := httptest.NewRecorder()
		b.routes.ServeHTTP(w, req)
		cookies := (&http.Response{Header: w.Header()}).Cookies()
		if len(cookies) != 1 || cookies[0].Name != browserCookie || cookies[0].Value == original+"changed" || len(b.app.sessions.browsers) != 0 {
			t.Fatal("anonymous page retained a modified binding or reserved a slot")
		}
		time.Sleep(anonymousLifetime)
		b.begin(t, "/login", "")
		if b.cookie.Value == original || b.app.sessions.browsers[sessionDigest(original)] != nil {
			t.Fatal("expired page cookie selected a new record")
		}
	})
}

func TestExpiredBrowserCannotReappear(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		b := newSessionBrowser(t)
		old := b.begin(t, "/login", "")
		stale := b.cookie
		time.Sleep(anonymousLifetime)
		synctest.Wait()
		b.callback(t, old, "", "alice", http.StatusConflict)
		fresh := b.begin(t, "/login", "")
		if b.cookie.Value == stale.Value {
			t.Fatal("expired binding reissued")
		}
		b.callback(t, old, "", "alice", http.StatusConflict)
		original := *b
		original.cookie = stale
		original.callback(t, old, "", "alice", http.StatusConflict)
		original.callback(t, fresh, "", "alice", http.StatusConflict)
		b.callback(t, fresh, "", "alice", http.StatusSeeOther)
	})
}

func TestFullBrowserStorePreservesActiveSessions(t *testing.T) {
	b := newSessionBrowser(t)
	alice := issuedSession(t, b.callback(t, b.begin(t, "/login", ""), "", "alice", http.StatusSeeOther))
	for range maxSessions - 1 {
		if _, _, err := b.app.sessions.snapshot("", ""); err != nil {
			t.Fatal(err)
		}
	}
	other := &sessionBrowser{app: b.app, login: b.login, routes: b.routes}
	if w := other.get(t, "/login", ""); w.Code != http.StatusServiceUnavailable || other.cookie != nil {
		t.Fatal("full store allocated another binding")
	}
	page := &sessionBrowser{app: b.app, login: b.login, routes: b.routes}
	if w := page.get(t, "/projects", ""); w.Code != http.StatusOK || page.cookie == nil || len(b.app.sessions.browsers) != maxSessions {
		t.Fatal("anonymous page required a session slot")
	}
	if w := page.get(t, "/settings", ""); w.Code != http.StatusOK || w.Header().Get("Set-Cookie") != "" {
		t.Fatal("viewing another page replaced a valid unclaimed browser cookie")
	}
	if w := page.get(t, "/login", ""); w.Code != http.StatusServiceUnavailable || len(b.app.sessions.browsers) != maxSessions {
		t.Fatal("an unclaimed page cookie bypassed login capacity")
	}
	if w := other.get(t, "/", alice); w.Code != http.StatusOK || other.cookie != nil {
		t.Fatal("authenticated page required a free browser slot")
	}
	if w := other.get(t, "/login", alice); w.Code != http.StatusConflict {
		t.Fatal("a missing browser binding created an independent sign-in")
	}
	fresh := b.begin(t, "/switch-account", alice)
	bob := issuedSession(t, b.callback(t, fresh, alice, "bob", http.StatusSeeOther))
	if b.app.sessions.load(alice).account != "" || b.app.sessions.load(bob).account != "bob" {
		t.Fatal("failed to rotate at capacity")
	}
	// A valid bearer and CSRF token identify the session even with no browser cookie.
	pending := b.begin(t, "/switch-account", bob)
	other.logout(t, bob)
	if b.app.sessions.load(bob).account != "" {
		t.Fatal("logout without a browser cookie did not retire the bearer")
	}
	b.callback(t, pending, bob, "alice", http.StatusConflict)
	// An expired binding can reclaim its own slot before its timer runs.
	oldKey := sessionDigest(b.cookie.Value)
	store := &b.app.sessions
	store.mu.Lock()
	store.browsers[oldKey].expiresAt = time.Now()
	store.mu.Unlock()
	b.begin(t, "/login", "")
	if sessionDigest(b.cookie.Value) == oldKey || store.browsers[oldKey] != nil || len(store.browsers) != maxSessions {
		t.Fatal("expired binding did not reclaim its slot with a fresh browser key")
	}
}

func TestAnonymousSiblingsRequireExactIdentityAndCurrentCookie(t *testing.T) {
	s := newSessionStore()
	a, cookie, err := s.snapshot("", "")
	if err != nil {
		t.Fatal(err)
	}
	source := providerSession{issuer: "issuer", clientID: "client", subject: "alice", sid: "sid"}
	id, err := s.rotate("", a.Binding, a, "local", source, zlynauth.Secret{})
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		id, account string
		source      providerSession
	}{
		{"", "local", source}, {"stale", "local", source}, {id, "other", source},
		{id, "local", providerSession{"other", "client", "alice", "sid"}},
		{id, "local", providerSession{"issuer", "other", "alice", "sid"}},
		{id, "local", providerSession{"issuer", "client", "other", "sid"}},
		{id, "local", providerSession{"issuer", "client", "alice", "other"}},
	} {
		if next, err := s.rotate(tc.id, a.Binding, a, tc.account, tc.source, zlynauth.Secret{}); next != "" || !errors.Is(err, errSessionChanged) {
			t.Fatal("sibling navigated with a different identity or bearer")
		}
	}
	if next, err := s.rotate(id, a.Binding, a, "local", source, zlynauth.Secret{}); next != "" || err != nil {
		t.Fatal("anonymous sibling did not preserve the winner")
	}
	live, _, err := s.snapshot(cookie, id)
	if err != nil {
		t.Fatal(err)
	}
	rotated, err := s.rotate(id, a.Binding, live, "local", source, zlynauth.Secret{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.rotate(rotated, a.Binding, a, "local", source, zlynauth.Secret{}); !errors.Is(err, errSessionChanged) {
		t.Fatal("sibling joined after another admission")
	}
}

func TestConcurrentCookieFreeCallbacksAdmitOneBearer(t *testing.T) {
	s := newSessionStore()
	a, _, err := s.snapshot("", "")
	if err != nil {
		t.Fatal(err)
	}
	results := make(chan error, 2)
	for range 2 {
		go func() {
			_, err := s.rotate("", a.Binding, a, "alice", providerSession{}, zlynauth.Secret{})
			results <- err
		}()
	}
	first, second := <-results, <-results
	if first != nil {
		first, second = second, first
	}
	if first != nil || !errors.Is(second, errSessionChanged) || len(s.bearers) != 1 {
		t.Fatal("expected exactly one successful concurrent commit")
	}
}

func TestLogoutWithDifferentBrowserBinding(t *testing.T) {
	b := newSessionBrowser(t)
	other := &sessionBrowser{app: b.app, routes: b.routes, login: b.login}
	alice := issuedSession(t, b.callback(t, b.begin(t, "/login", ""), "", "alice", http.StatusSeeOther))
	bob := issuedSession(t, other.callback(t, other.begin(t, "/login", ""), "", "bob", http.StatusSeeOther))
	pending := b.begin(t, "/login/projects", alice)
	independent := other.begin(t, "/login/settings", bob)
	other.logout(t, alice)
	if b.app.sessions.load(bob).account != "bob" || b.app.sessions.load(alice).account != "" {
		t.Fatal("logout selected the browser cookie's session instead of the authenticated bearer")
	}
	b.callback(t, pending, alice, "alice", http.StatusConflict)
	other.callback(t, independent, bob, "bob", http.StatusSeeOther)
}

func TestCurrentRevisionCanRecoverWithChangedStaleCookie(t *testing.T) {
	b := newSessionBrowser(t)
	alice := issuedSession(t, b.callback(t, b.begin(t, "/login", ""), "", "alice", http.StatusSeeOther))
	fresh := b.begin(t, "/login", "stale-before-redirect")
	bob := issuedSession(t, b.callback(t, fresh, "stale-after-redirect", "bob", http.StatusSeeOther))
	if b.app.sessions.load(alice).account != "" || b.app.sessions.load(bob).account != "bob" {
		t.Fatal("fresh browser-bound sign-in did not retire its prior bearer")
	}
}

func TestCallbackRefusesForeignLiveBearer(t *testing.T) {
	b := newSessionBrowser(t)
	other := &sessionBrowser{app: b.app, routes: b.routes, login: b.login}
	alice := issuedSession(t, b.callback(t, b.begin(t, "/login", ""), "", "alice", http.StatusSeeOther))
	attempt := other.begin(t, "/login", "")
	other.callback(t, attempt, alice, "bob", http.StatusConflict)
	if b.app.sessions.load(alice).account != "alice" || len(b.app.sessions.bearers) != 1 {
		t.Fatal("foreign bearer changed an unrelated browser session")
	}
}
