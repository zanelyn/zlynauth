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

func TestBackChannelLogoutVerificationFailure(t *testing.T) {
	b := newSessionBrowser(t)
	b.login.verifyLogout = func(*http.Request) (web.LogoutEvent, error) {
		return web.LogoutEvent{}, errors.New("private upstream details")
	}
	req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, backChannelLogoutPath, strings.NewReader("logout_token=signed"))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	w := httptest.NewRecorder()
	b.routes.ServeHTTP(w, req)
	if w.Code != http.StatusBadRequest || w.Header().Get("Cache-Control") != "no-store" ||
		w.Header().Get("Set-Cookie") != "" || w.Body.Len() != 0 || len(b.app.sessions.logouts) != 0 {
		t.Fatal("failed verification changed state or exposed diagnostics")
	}
}

func TestBackChannelLogoutCommitAndRetry(t *testing.T) {
	b := newSessionBrowser(t)
	const issuer = "https://issuer.example"
	login := func(sub, sid string) string {
		t.Helper()
		browser := &sessionBrowser{app: b.app, login: b.login, routes: b.routes}
		b.login.sid = sid
		return issuedSession(t, browser.callback(t, browser.begin(t, "/login", ""), "", sub, http.StatusSeeOther))
	}
	first, second, other := login("alice", "one"), login("alice", "two"), login("bob", "one")
	s := &b.app.sessions
	exp := time.Now().Add(time.Hour)
	event := web.LogoutEvent{Issuer: issuer, ClientID: b.app.clientID, Subject: "alice", SessionID: "one", JWTID: "event", ExpiresAt: exp}
	b.login.verifyLogout = func(*http.Request) (web.LogoutEvent, error) { return event, nil }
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
	event.ClientID = "another-client"
	deliver(http.StatusOK)
	event.ClientID = b.app.clientID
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
	b := newSessionBrowser(t)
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
	if err := b.app.sessions.applyLogout(web.LogoutEvent{
		Issuer: b.login.identity.Issuer, ClientID: b.app.clientID, Subject: "alice", SessionID: "first", JWTID: "one", ExpiresAt: time.Now().Add(time.Hour),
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
		b := newSessionBrowser(t)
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
		first := web.LogoutEvent{Issuer: b.login.identity.Issuer, ClientID: b.app.clientID, Subject: "alice", SessionID: "retired", JWTID: "first", ExpiresAt: time.Now().Add(time.Second)}
		if err := s.applyLogout(first); err != nil {
			t.Fatal(err)
		}
		freshRecovery := recoveryBrowser.begin(t, "/login", "stale-cookie")
		// These attempts captured logout epochs before and after the logout notification.
		b.login.sid = "retired"
		recoveryBrowser.callback(t, recovery, "stale-cookie", "alice", http.StatusConflict)
		time.Sleep(time.Second)
		second := first
		second.JWTID, second.SessionID, second.ExpiresAt = "second", "other", time.Now().Add(time.Second)
		if err := s.applyLogout(second); err != nil {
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
		if err := s.applyLogout(third); err != nil {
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
	b := newSessionBrowser(t)
	stale := issuedSession(t, b.callback(t, b.begin(t, "/login", ""), "", "alice", http.StatusSeeOther))
	if err := b.app.sessions.applyLogout(web.LogoutEvent{
		Issuer: b.login.identity.Issuer, ClientID: b.app.clientID, Subject: "alice", JWTID: "first", ExpiresAt: time.Now().Add(time.Hour),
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
