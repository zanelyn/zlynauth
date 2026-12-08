package main

import (
	"crypto/sha256"
	"net/http"
	"time"

	"github.com/zanelyn/zlynauth/web"
)

const backChannelLogoutPath = "/backchannel-logout"
const maxLogoutReceipts = 4096
const maxExpiredLogoutFences = 4096

type providerSession struct {
	issuer, clientID, subject, sid string
}

type logoutReceipt struct {
	issuer, clientID string
	jtiDigest        [sha256.Size]byte
}

// logoutTarget retains only fixed-size digests of the verified lookup fields.
type logoutTarget struct {
	issuer, clientID, subject, sid [sha256.Size]byte
}

func (source providerSession) logoutTarget() logoutTarget {
	return logoutTarget{
		issuer: sha256.Sum256([]byte(source.issuer)), clientID: sha256.Sum256([]byte(source.clientID)),
		subject: sha256.Sum256([]byte(source.subject)), sid: sha256.Sum256([]byte(source.sid)),
	}
}

var absentLogoutClaim = sha256.Sum256(nil)

type logoutFence struct {
	target logoutTarget
	epoch  uint64
}

type completedLogout struct {
	logoutFence
	expiresAt time.Time
}

// rememberExpired releases the replay slot while retaining its admission fence.
// If the bounded history wraps, attempts predating the evicted fence must restart.
func (s *sessionStore) rememberExpired(fence logoutFence) {
	if len(s.expiredFences) < maxExpiredLogoutFences {
		s.expiredFences = append(s.expiredFences, fence)
		return
	}
	evicted := s.expiredFences[s.nextExpiredFence]
	s.oldestAdmissionEpoch = max(s.oldestAdmissionEpoch, evicted.epoch)
	s.expiredFences[s.nextExpiredFence] = fence
	s.nextExpiredFence = (s.nextExpiredFence + 1) % maxExpiredLogoutFences
}

func (target logoutTarget) matches(source logoutTarget) bool {
	return target.issuer == source.issuer && target.clientID == source.clientID &&
		(target.subject == absentLogoutClaim || target.subject == source.subject) &&
		(target.sid == absentLogoutClaim || target.sid == source.sid)
}

// loggedOutSince runs under mu, after verification and before session admission.
func (s *sessionStore) loggedOutSince(epoch uint64, source providerSession) bool {
	if epoch == s.logoutEpoch {
		return false
	}
	if epoch < s.oldestAdmissionEpoch {
		return true
	}
	lookup := source.logoutTarget()
	for _, fence := range s.expiredFences {
		if fence.epoch > epoch && fence.target.matches(lookup) {
			return true
		}
	}
	for _, logout := range s.logouts {
		if logout.epoch > epoch && logout.target.matches(lookup) {
			return true
		}
	}
	return false
}

func (a *application) backChannelLogout(w http.ResponseWriter, r *http.Request) {
	event, err := a.login.VerifyBackChannelLogout(r)
	if err != nil || a.sessions.applyLogout(event) != nil {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	w.WriteHeader(http.StatusOK)
}

// applyLogout commits the replay receipt and session invalidation under the
// same lock. In a shared store, perform both writes in one database transaction.
func (s *sessionStore) applyLogout(event web.LogoutEvent) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now()
	if !now.Before(event.ExpiresAt) {
		return web.ErrInvalidLogoutToken
	}
	for receipt, logout := range s.logouts {
		if !now.Before(logout.expiresAt) {
			s.rememberExpired(logout.logoutFence)
			delete(s.logouts, receipt)
		}
	}
	key := logoutReceipt{issuer: event.Issuer, clientID: event.ClientID, jtiDigest: sha256.Sum256([]byte(event.JWTID))}
	if _, done := s.logouts[key]; done {
		return nil
	}
	if len(s.logouts) >= maxLogoutReceipts {
		return errSessionCapacity
	}
	target := providerSession{issuer: event.Issuer, clientID: event.ClientID, subject: event.Subject, sid: event.SessionID}.logoutTarget()
	for _, browser := range s.bearers {
		if target.matches(browser.current.upstream.logoutTarget()) {
			s.clearCurrent(browser)
		}
	}
	s.logoutEpoch++
	s.logouts[key] = completedLogout{logoutFence: logoutFence{target: target, epoch: s.logoutEpoch}, expiresAt: event.ExpiresAt}
	return nil
}
