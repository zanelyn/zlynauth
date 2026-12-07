// Package jwks verifies compact issuer-signed tokens with a bounded, shared JWKS cache.
package jwks

import (
	"context"
	"errors"
	"net/http"
	"sync"
	"sync/atomic"
	"time"

	"github.com/zanelyn/zlynauth"
	"github.com/zanelyn/zlynauth/internal/oauthhttp"
)

// ErrInvalid indicates a rejected header, key selection or signature.
var ErrInvalid = errors.New("invalid signed token")

// ErrUnavailable indicates that the issuer's signing keys could not be obtained.
var ErrUnavailable = errors.New("issuer signing keys unavailable")

// Set caches one trusted issuer's public signing keys. It is safe for concurrent use.
type Set struct {
	client  *http.Client
	uri     string
	current atomic.Pointer[snapshot]
	// mu protects refresh bookkeeping. Fetching and signature verification run outside it.
	mu         sync.Mutex
	inFlight   *refresh
	retryAfter time.Time
	lastError  error
}

type refresh struct {
	done    chan struct{}
	waiters int // Protected by Set.mu while this refresh is in flight.
	keys    *snapshot
	err     error
}

type snapshot struct {
	keys          []signingKey
	publishedKeys int // Original JWKS array length, including ineligible keys.
	expires       time.Time
}

const (
	lifetime          = 5 * time.Minute
	maxRefreshWaiters = 64
)

// New binds the cache to an issuer's validated HTTPS URI and bounded OAuth HTTP client.
func New(client *http.Client, uri string) *Set {
	return &Set{client: client, uri: uri}
}

func (s *snapshot) fresh() bool { return s != nil && time.Now().Before(s.expires) }

func (s *snapshot) verify(jws *compactSignature, purpose Purpose) ([]byte, bool) {
	if !s.fresh() {
		return nil, false
	}
	if purpose != AccessToken && jws.kid == "" && s.publishedKeys > 1 {
		return nil, false
	}
	var selected *signingKey
	for i := range s.keys {
		key := &s.keys[i]
		if key.algorithm != jws.algorithm.name || jws.kid != "" && jws.kid != key.id {
			continue
		}
		if selected != nil && selected.material != key.material {
			return nil, false
		}
		selected = key
	}
	if selected == nil {
		return nil, false
	}
	if !jws.verifies(selected.verifier) || !s.fresh() {
		return nil, false
	}
	return jws.payload, true
}

// Verify checks the protected header, selects exactly one eligible key and returns
// the authenticated payload. The caller validates claims for its own purpose.
// IDToken, UserInfo and LogoutToken require kid when the issuer publishes multiple JWKs.
// A miss may start a shared refresh bounded by the HTTP client's timeout.
// Up to 64 callers can wait for the same refresh. Further misses return ErrUnavailable.
// Caller cancellation releases its slot and ends only that caller's wait.
func (s *Set) Verify(ctx context.Context, raw string, algorithms []zlynauth.SigningAlgorithm, purpose Purpose) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	jws, err := parse(raw, algorithms, purpose)
	if err != nil {
		return nil, err
	}
	seen := s.current.Load()
	if payload, ok := seen.verify(jws, purpose); ok {
		return payload, nil
	}
	latest, err := s.updated(ctx, seen)
	if err != nil {
		return nil, err
	}
	if payload, ok := latest.verify(jws, purpose); ok {
		return payload, nil
	}
	if len(latest.keys) == 0 {
		return nil, ErrUnavailable
	}
	s.mu.Lock()
	if s.current.Load() == latest {
		s.retryAfter = time.Now().Add(time.Second)
	}
	s.mu.Unlock()
	return nil, ErrInvalid
}

func (s *Set) updated(ctx context.Context, seen *snapshot) (*snapshot, error) {
	s.mu.Lock()
	if err := ctx.Err(); err != nil {
		s.mu.Unlock()
		return nil, err
	}
	latest := s.current.Load()
	if latest != seen && latest.fresh() {
		s.mu.Unlock()
		return latest, nil
	}
	flight := s.inFlight
	if flight == nil {
		if time.Now().Before(s.retryAfter) {
			err := s.lastError
			if err == nil && latest.fresh() {
				err = ErrInvalid
			}
			if err != nil {
				s.mu.Unlock()
				return nil, err
			}
		}
		flight = &refresh{done: make(chan struct{})}
		s.inFlight = flight
		// #nosec G118 -- The Set owns this refresh and bounds it by its HTTP timeout.
		go s.refresh(flight)
	} else if flight.waiters >= maxRefreshWaiters {
		s.mu.Unlock()
		return nil, ErrUnavailable
	}
	flight.waiters++
	s.mu.Unlock()

	select {
	case <-ctx.Done():
		s.mu.Lock()
		flight.waiters--
		s.mu.Unlock()
		return nil, ctx.Err()
	case <-flight.done:
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		return flight.keys, flight.err
	}
}

func (s *Set) refresh(flight *refresh) {
	timeout := s.client.Timeout
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	latest, err := s.fetch(ctx)
	if ctx.Err() != nil {
		latest, err = nil, errors.Join(ErrUnavailable, ctx.Err())
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	if err != nil || s.current.Load() != nil {
		s.retryAfter = time.Now().Add(time.Second)
	}
	if latest != nil {
		// A well-formed replacement is authoritative, even if all keys were retired.
		s.current.Store(latest)
	}
	s.lastError = err
	flight.keys, flight.err = latest, err
	s.inFlight = nil
	close(flight.done)
}

func (s *Set) fetch(ctx context.Context) (*snapshot, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, s.uri, nil)
	if err != nil {
		return nil, ErrUnavailable
	}
	req.Header.Set("Accept", "application/jwk-set+json, application/json")
	document, _, err := oauthhttp.Document(s.client, req, "application/jwk-set+json")
	if err != nil {
		return nil, oauthhttp.UnavailableError(ctx, err, ErrUnavailable)
	}
	latest, err := decodeKeys(document)
	if err != nil {
		return nil, err
	}
	latest.expires = time.Now().Add(lifetime)
	if len(latest.keys) == 0 {
		return latest, ErrUnavailable
	}
	return latest, nil
}
