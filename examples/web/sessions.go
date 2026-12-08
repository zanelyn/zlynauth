package main

import (
	"crypto/rand"
	"crypto/subtle"
	"errors"
	"sync"
	"time"

	"github.com/zanelyn/zlynauth"
)

const (
	sessionLifetime   = time.Hour
	anonymousLifetime = 15 * time.Minute
	maxSessions       = 4096
)

var (
	errSessionChanged  = errors.New("session has changed")
	errSessionCapacity = errors.New("session capacity reached")
)

type session struct {
	account, logoutCSRF, digest string
	upstream                    providerSession
	idTokenHint                 zlynauth.Secret
	fromAnonymous               bool
}

type browserState struct {
	revision  uint64
	current   session
	expiresAt time.Time
	timer     *time.Timer
	// Nonzero while the first sign-in redirects are being prepared. The first
	// success publishes this record. The last failure releases it.
	preparing int
}

type sessionStore struct {
	mu                   sync.Mutex
	bindings             browserBindings
	browsers             map[string]*browserState
	bearers              map[string]*browserState
	logoutEpoch          uint64
	logouts              map[logoutReceipt]completedLogout
	expiredFences        []logoutFence
	nextExpiredFence     int
	oldestAdmissionEpoch uint64
}

func newSessionStore() sessionStore {
	return sessionStore{
		bindings: newBrowserBindings(),
		browsers: make(map[string]*browserState),
		bearers:  make(map[string]*browserState),
		logouts:  make(map[logoutReceipt]completedLogout),
	}
}

func (s *sessionStore) load(id string) session {
	if id == "" {
		return session{}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if b := s.bearers[sessionDigest(id)]; b != nil && time.Now().Before(b.expiresAt) {
		return b.current
	}
	return session{}
}

// foreignBearer runs under mu. A current bearer from a different browser
// cannot take part in this browser's sign-in.
func (s *sessionStore) foreignBearer(digest string, b *browserState, now time.Time) bool {
	owner := s.bearers[digest]
	return owner != nil && owner != b && now.Before(owner.expiresAt)
}

// pageCookie returns a new binding only when the browser has neither an active
// record nor a claimable page cookie. Visiting a page never reserves a slot.
func (s *sessionStore) pageCookie(cookie string) string {
	now := time.Now()
	if cookie == "" {
		return s.bindings.issue(now)
	}
	if s.bindings.claimable(cookie, now) {
		return ""
	}
	s.mu.Lock()
	b := s.browsers[sessionDigest(cookie)]
	active := b != nil && now.Before(b.expiresAt)
	s.mu.Unlock()
	if active {
		return ""
	}
	return s.bindings.issue(now)
}

// snapshot reserves a slot for a new sign-in or reads the established revision.
// Only a binding issued by this process and still in its claim window can
// select a new record. Its claim window ends no later than the record expires.
func (s *sessionStore) snapshot(presented, id string) (loginAttempt, string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now()
	browser := sessionDigest(presented)
	b := s.browsers[browser]
	if s.foreignBearer(sessionDigest(id), b, now) {
		return loginAttempt{}, "", errSessionChanged
	}
	var cookie string
	if b != nil && !now.Before(b.expiresAt) {
		s.forget(browser, b)
		b = nil
		presented = ""
	}
	if b == nil {
		if len(s.browsers) >= maxSessions {
			return loginAttempt{}, "", errSessionCapacity
		}
		if !s.bindings.claimable(presented, now) {
			cookie = s.bindings.issue(now)
			browser = sessionDigest(cookie)
		}
		b = &browserState{expiresAt: now.Add(anonymousLifetime), preparing: 1}
		s.browsers[browser] = b
		b.timer = time.AfterFunc(anonymousLifetime, func() { s.expire(browser) })
	} else if b.preparing != 0 {
		b.preparing++
	}
	return loginAttempt{Binding: browser, Revision: b.revision, Epoch: s.logoutEpoch}, cookie, nil
}

// expire releases even an idle session's ID token hint. Successful admission
// extends the browser deadline, so a previously scheduled sweep may be early.
func (s *sessionStore) expire(browser string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if b := s.browsers[browser]; b != nil {
		if delay := time.Until(b.expiresAt); delay > 0 {
			b.timer.Reset(delay)
		} else {
			s.forget(browser, b)
		}
	}
}

func (s *sessionStore) forget(browser string, b *browserState) {
	b.timer.Stop()
	delete(s.bearers, b.current.digest)
	delete(s.browsers, browser)
}

func (s *sessionStore) finishBegin(binding string, success bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	b := s.browsers[binding]
	if b == nil || b.preparing == 0 {
		return
	}
	if success {
		b.preparing = 0
		return
	}
	b.preparing--
	if b.preparing == 0 {
		s.forget(binding, b)
	}
}

func (s *sessionStore) clearCurrent(b *browserState) {
	delete(s.bearers, b.current.digest)
	b.current = session{}
	b.revision++
}

func (s *sessionStore) rotate(id, browser string, attempt loginAttempt, account string, upstream providerSession, hint zlynauth.Secret) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now()
	b := s.browsers[browser]
	if b == nil || browser != attempt.Binding || !now.Before(b.expiresAt) || s.loggedOutSince(attempt.Epoch, upstream) {
		return "", errSessionChanged
	}
	presented := sessionDigest(id)
	current := b.current
	if b.revision != attempt.Revision {
		// The winning anonymous callback already set the cookie. A matching
		// sibling can finish its own navigation without changing that session.
		if current.fromAnonymous && b.revision == attempt.Revision+1 &&
			current.digest == presented && current.account == account && current.upstream == upstream {
			return "", nil
		}
		return "", errSessionChanged
	}
	if s.foreignBearer(presented, b, now) {
		return "", errSessionChanged
	}
	next := rand.Text()
	s.clearCurrent(b)
	b.current = session{
		account: account, upstream: upstream, logoutCSRF: rand.Text(), idTokenHint: hint,
		digest: sessionDigest(next), fromAnonymous: current.digest == "",
	}
	b.expiresAt = now.Add(sessionLifetime)
	s.bearers[b.current.digest] = b
	return next, nil
}

func (s *sessionStore) end(id, csrf string) (zlynauth.Secret, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	b := s.bearers[sessionDigest(id)]
	if b == nil || !time.Now().Before(b.expiresAt) || subtle.ConstantTimeCompare([]byte(b.current.logoutCSRF), []byte(csrf)) != 1 {
		return zlynauth.Secret{}, false
	}
	hint := b.current.idTokenHint
	s.clearCurrent(b)
	return hint, true
}
