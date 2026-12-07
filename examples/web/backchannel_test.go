package main

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/zanelyn/zlynauth/web"
)

func TestBackChannelLogoutForm(t *testing.T) {
	b := newSessionBrowser()
	var calls int
	b.login.verifyLogout = func(raw string) (web.LogoutEvent, error) {
		calls++
		if raw != "signed" {
			return web.LogoutEvent{}, errors.New("private upstream details")
		}
		return web.LogoutEvent{Issuer: "https://issuer.example", Subject: "unknown", JWTID: "unique", ExpiresAt: time.Now().Add(time.Hour)}, nil
	}
	const form = "application/x-www-form-urlencoded"
	for _, tc := range []struct {
		method, media, body, query string
		verified, ok               bool
	}{
		{"POST", form + "; charset=UTF-8", "extension=abc&logout_token=signed", "?logout_token=wrong", true, true},
		{"POST", form, "logout_token=signed", "?ignored=%zz", true, true},
		{"POST", form, "logout_token=bad", "", true, false},
		{"POST", form, "unrelated=x", "?logout_token=signed", false, false},
		{"POST", form, "logout_token=", "", false, false},
		{"POST", form, "logout_token=signed&logout_token=signed", "", false, false},
		{"POST", form, "logout_token=signed&form=%0Z", "", false, false},
		{"POST", form, "logout_token=signed&extra=" + strings.Repeat("a", 256<<10), "", false, false},
		{"POST", "application/json", "logout_token=signed", "", false, false},
		{"POST", "", "logout_token=signed", "", false, false},
		{"GET", form, "logout_token=signed", "", false, false},
	} {
		req := httptest.NewRequestWithContext(t.Context(), tc.method, backChannelLogoutPath+tc.query, strings.NewReader(tc.body))
		req.Header.Set("Content-Type", tc.media)
		req.Header.Set("Origin", "https://issuer.example")
		req.Header.Set("Cookie", sessionCookie+"=unrelated")
		w := httptest.NewRecorder()
		before := calls
		b.routes.ServeHTTP(w, req)
		status := http.StatusBadRequest
		if tc.ok {
			status = http.StatusOK
		}
		if w.Code != status || w.Header().Get("Cache-Control") != "no-store" ||
			w.Header().Get("Set-Cookie") != "" || w.Body.Len() != 0 || (calls > before) != tc.verified {
			t.Errorf("%s %s: status %d, verification %t", tc.method, tc.media, w.Code, calls > before)
		}
	}
}

func TestBackChannelLogoutCommitAndRetry(t *testing.T) {
	b := newSessionBrowser()
	const issuer = "https://issuer.example"
	const clientID = "web-client"
	b.app.clientID = clientID
	login := func(sub, sid string) string {
		t.Helper()
		browser := &sessionBrowser{app: b.app, login: b.login, routes: b.routes}
		b.login.sid = sid
		return issuedSession(t, browser.callback(t, browser.begin(t, "/login", ""), "", sub, http.StatusSeeOther))
	}
	first, second, other := login("alice", "one"), login("alice", "two"), login("bob", "one")
	s := &b.app.sessions
	exp := time.Now().Add(time.Hour)
	event := web.LogoutEvent{Issuer: issuer, Subject: "alice", SessionID: "one", JWTID: "event", ExpiresAt: exp}
	b.login.verifyLogout = func(string) (web.LogoutEvent, error) { return event, nil }
	deliver := func(want int) {
		t.Helper()
		req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, backChannelLogoutPath, strings.NewReader("logout_token=verified"))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		w := httptest.NewRecorder()
		b.routes.ServeHTTP(w, req)
		if w.Code != want || w.Header().Get("Cache-Control") != "no-store" {
			t.Fatalf("logout HTTP %d, want %d", w.Code, want)
		}
	}
	for i := range maxLogoutReceipts {
		s.logouts[logoutReceipt{issuer: strconv.Itoa(i)}] = completedLogout{expiresAt: exp}
	}
	deliver(http.StatusBadRequest)
	if s.load(first).account == "" || len(s.logouts) != maxLogoutReceipts {
		t.Fatal("failed receipt insertion invalidated a session or recorded completion")
	}
	s.logouts[logoutReceipt{issuer: "0"}] = completedLogout{expiresAt: time.Now()}
	deliver(http.StatusOK)
	if s.load(first).account != "" || s.load(second).account == "" || s.load(other).account == "" {
		t.Fatal("retry did not invalidate exactly the matching subject and sid")
	}
	fresh := login("alice", "one")
	deliver(http.StatusOK)
	if s.load(fresh).account == "" {
		t.Fatal("redelivery of a completed event invalidated a new session")
	}
	for i := 1; i < 6; i++ {
		delete(s.logouts, logoutReceipt{issuer: strconv.Itoa(i)})
	}
	event.JWTID, event.SessionID = "missing", "absent"
	deliver(http.StatusOK)
	if s.load(fresh).account == "" || s.load(second).account == "" {
		t.Fatal("an unknown sid caused a subject-wide logout")
	}
	// Even with the same jti, receipts and sessions belong to one registration.
	event.SessionID, event.JWTID = "", "subject-wide"
	b.app.clientID = "another-client"
	deliver(http.StatusOK)
	b.app.clientID = clientID
	event.Issuer = "https://other.example"
	deliver(http.StatusOK)
	if s.load(fresh).account == "" || s.load(second).account == "" {
		t.Fatal("a different issuer or registration revoked this client's session")
	}
	event.Issuer = issuer
	deliver(http.StatusOK)
	if s.load(fresh).account != "" || s.load(second).account != "" || s.load(other).account == "" {
		t.Fatal("subject-wide logout crossed subject or registration boundaries")
	}
	event.Subject, event.SessionID, event.JWTID = "", "one", "sid-only"
	deliver(http.StatusOK)
	if s.load(other).account != "" {
		t.Fatal("sid-only logout left a matching session active")
	}
}

func TestBackChannelLogoutFencesPendingCallbacks(t *testing.T) {
	b := newSessionBrowser()
	b.login.sid = "first"
	anon := b.begin(t, "/login", "")
	first := issuedSession(t, b.callback(t, b.begin(t, "/login", ""), "", "alice", http.StatusSeeOther))
	stale := b.begin(t, "/login", "lost-cookie")
	b.login.sid = "second"
	// A sibling tab now has a cookie for the first OP session. A pending
	// anonymous callback for another sid cannot silently adopt that cookie.
	b.callback(t, anon, first, "alice", http.StatusConflict)
	other := &sessionBrowser{app: b.app, login: b.login, routes: b.routes}
	sibling := issuedSession(t, other.callback(t, other.begin(t, "/login", ""), "", "alice", http.StatusSeeOther))
	if err := b.app.sessions.applyLogout(b.app.clientID, web.LogoutEvent{
		Issuer: b.login.identity.Issuer, Subject: "alice", SessionID: "first", JWTID: "one", ExpiresAt: time.Now().Add(time.Hour),
	}); err != nil {
		t.Fatal(err)
	}
	b.login.sid = "first"
	b.callback(t, anon, "", "alice", http.StatusConflict)
	b.callback(t, stale, "lost-cookie", "alice", http.StatusConflict)
	if b.app.sessions.load(first).account != "" || b.app.sessions.load(sibling).account != "alice" {
		t.Fatal("the logout did not preserve the independent browser session")
	}
}

func TestAdmissionAfterReceiptExpiryAndHistoryEviction(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		b := newSessionBrowser()
		s := &b.app.sessions
		b.login.sid = "independent"
		live := issuedSession(t, b.callback(t, b.begin(t, "/login", ""), "", "alice", http.StatusSeeOther))
		pending := b.begin(t, "/login", "")
		otherBrowser := &sessionBrowser{app: b.app, login: b.login, routes: b.routes}
		otherPending := otherBrowser.begin(t, "/login", "")
		waitingBrowser := &sessionBrowser{app: b.app, login: b.login, routes: b.routes}
		waiting := waitingBrowser.begin(t, "/login", "")
		recoveryBrowser := &sessionBrowser{app: b.app, login: b.login, routes: b.routes}
		recovery := recoveryBrowser.begin(t, "/login", "stale-cookie")
		first := web.LogoutEvent{Issuer: b.login.identity.Issuer, Subject: "alice", SessionID: "retired", JWTID: "first", ExpiresAt: time.Now().Add(time.Second)}
		if err := s.applyLogout(b.app.clientID, first); err != nil {
			t.Fatal(err)
		}
		freshRecovery := recoveryBrowser.begin(t, "/login", "stale-cookie")
		// These attempts captured logout epochs before and after the logout notification.
		b.login.sid = "retired"
		recoveryBrowser.callback(t, recovery, "stale-cookie", "alice", http.StatusConflict)
		time.Sleep(time.Second)
		second := first
		second.JWTID, second.SessionID, second.ExpiresAt = "second", "other", time.Now().Add(time.Second)
		if err := s.applyLogout(b.app.clientID, second); err != nil {
			t.Fatal(err)
		}
		if len(s.logouts) != 1 || len(s.expiredFences) != 1 {
			t.Fatal("expiry did not release the first receipt while retaining its fence")
		}
		b.callback(t, pending, "", "alice", http.StatusConflict)
		recoveryBrowser.callback(t, recovery, "stale-cookie", "alice", http.StatusConflict)
		recoveryBrowser.callback(t, freshRecovery, "stale-cookie", "alice", http.StatusSeeOther)
		// Both target fields must match even after the receipt expires.
		otherBrowser.callback(t, otherPending, "", "bob", http.StatusSeeOther)
		b.login.sid = "different"
		b.callback(t, pending, "", "alice", http.StatusSeeOther)
		afterEvictedFence := otherBrowser.begin(t, "/login", "")
		s.expiredFences = append(s.expiredFences, make([]logoutFence, maxExpiredLogoutFences-1)...)
		time.Sleep(time.Second)
		third := second
		third.JWTID, third.ExpiresAt = "third", time.Now().Add(time.Minute)
		if err := s.applyLogout(b.app.clientID, third); err != nil {
			t.Fatal(err)
		}
		if len(s.expiredFences) != maxExpiredLogoutFences || len(s.logouts) != 1 {
			t.Fatal("history pressure consumed a receipt slot or exceeded the history bound")
		}
		waitingBrowser.callback(t, waiting, "", "alice", http.StatusConflict)
		otherBrowser.callback(t, afterEvictedFence, "", "alice", http.StatusSeeOther)
		if s.load(live).account != "" {
			t.Fatal("fresh admission left its predecessor active")
		}
		b.callback(t, b.begin(t, "/login", ""), "", "alice", http.StatusSeeOther)
	})
}

func TestAnonymousTabsAfterBackChannelLogout(t *testing.T) {
	b := newSessionBrowser()
	stale := issuedSession(t, b.callback(t, b.begin(t, "/login", ""), "", "alice", http.StatusSeeOther))
	if err := b.app.sessions.applyLogout(b.app.clientID, web.LogoutEvent{
		Issuer: b.login.identity.Issuer, Subject: "alice", JWTID: "first", ExpiresAt: time.Now().Add(time.Hour),
	}); err != nil {
		t.Fatal(err)
	}
	// Both tabs still send the retired bearer when they begin.
	projects := b.begin(t, "/login/projects", stale)
	settings := b.begin(t, "/login/settings", stale)
	winner := issuedSession(t, b.callback(t, settings, stale, "alice", http.StatusSeeOther))
	b.callback(t, projects, stale, "alice", http.StatusConflict)
	sibling := b.callback(t, projects, winner, "alice", http.StatusSeeOther)
	if sibling.Header().Get("Location") != "/projects#session-changed" || sibling.Header().Get("Set-Cookie") != "" || len(b.app.sessions.bearers) != 1 {
		t.Fatal("sibling did not keep the new session and its own destination")
	}
}
