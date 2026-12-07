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
}

type sessionStore struct {
	mu                   sync.Mutex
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
		browsers: make(map[string]*browserState),
		bearers:  make(map[string]*browserState),
		logouts:  make(map[logoutReceipt]completedLogout),
	}
}

func (s *sessionStore) load(id string) session {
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

// snapshot reads the existing revision. Only a new browser needs a write.
// Expired or unknown cookies can never select a newly allocated record.
func (s *sessionStore) snapshot(browser, id string) (loginAttempt, string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now()
	b := s.browsers[browser]
	if s.foreignBearer(sessionDigest(id), b, now) {
		return loginAttempt{}, "", errSessionChanged
	}
	var cookie string
	if b != nil && !now.Before(b.expiresAt) {
		s.forget(browser, b)
		b = nil
	}
	if b == nil {
		if len(s.browsers) >= maxSessions {
			return loginAttempt{}, "", errSessionCapacity
		}
		cookie = rand.Text()
		browser = sessionDigest(cookie)
		b = &browserState{expiresAt: now.Add(anonymousLifetime)}
		s.browsers[browser] = b
		time.AfterFunc(anonymousLifetime, func() { s.expire(browser) })
	}
	return loginAttempt{binding: browser, revision: b.revision, epoch: s.logoutEpoch}, cookie, nil
}

// expire releases even an idle session's ID token hint. Successful admission
// extends the browser deadline, so a previously scheduled sweep may be early.
func (s *sessionStore) expire(browser string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if b := s.browsers[browser]; b != nil {
		if delay := time.Until(b.expiresAt); delay > 0 {
			time.AfterFunc(delay, func() { s.expire(browser) })
		} else {
			s.forget(browser, b)
		}
	}
}

func (s *sessionStore) forget(browser string, b *browserState) {
	delete(s.bearers, b.current.digest)
	delete(s.browsers, browser)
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
	if b == nil || browser != attempt.binding || !now.Before(b.expiresAt) || s.loggedOutSince(attempt.epoch, upstream) {
		return "", errSessionChanged
	}
	presented := sessionDigest(id)
	current := b.current
	if b.revision != attempt.revision {
		// The winning anonymous callback already set the cookie. A matching
		// sibling can finish its own navigation without changing that session.
		if current.fromAnonymous && b.revision == attempt.revision+1 &&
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
