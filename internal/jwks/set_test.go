package jwks

import (
	"context"
	"crypto/elliptic"
	"errors"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/zanelyn/zlynauth"
	"github.com/zanelyn/zlynauth/internal/josetest"
)

func TestKeySetContentNegotiation(t *testing.T) {
	t.Parallel()
	key := ecKey(t, elliptic.P256())
	keys := document(t, josetest.Key{Key: key.Public()})
	token := signed(t, zlynauth.ES256, key, "", "")
	for _, mediaType := range []string{"application/jwk-set+json", "application/json"} {
		t.Run(mediaType, func(t *testing.T) {
			set := serve(func(r *http.Request) (*http.Response, error) {
				resp := response(keys)
				for mediaRange := range strings.SplitSeq(r.Header.Get("Accept"), ",") {
					if strings.TrimSpace(mediaRange) == mediaType {
						resp.Header.Set("Content-Type", mediaType)
						return resp, nil
					}
				}
				resp.StatusCode = http.StatusNotAcceptable
				return resp, nil
			})
			if _, err := set.Verify(t.Context(), token, Algorithms(), IDToken); err != nil {
				t.Fatalf("verification with an issuer serving only %s: %v", mediaType, err)
			}
		})
	}
}

func TestExpiredKeySnapshotDuringOutage(t *testing.T) {
	t.Parallel()
	key := rsaKey(t)
	doc := document(t, josetest.Key{Key: key.Public()})
	token := signed(t, zlynauth.RS256, key, "", "")
	synctest.Test(t, func(t *testing.T) {
		calls := 0
		online := true
		set := serve(func(*http.Request) (*http.Response, error) {
			calls++
			if !online {
				return nil, errors.New("connection lost")
			}
			resp := response(doc)
			resp.Header.Set("Cache-Control", "public, max-age=86400")
			return resp, nil
		})
		verify := func(want error, lookups int) {
			t.Helper()
			_, err := set.Verify(t.Context(), token, Algorithms(), IDToken)
			if !errors.Is(err, want) || calls != lookups {
				t.Fatalf("got %v after %d lookups, want %v after %d", err, calls, want, lookups)
			}
		}
		verify(nil, 1)
		online = false
		time.Sleep(5*time.Minute - time.Nanosecond)
		verify(nil, 1)
		time.Sleep(time.Nanosecond)
		verify(ErrUnavailable, 2)
		verify(ErrUnavailable, 2)
		online = true
		time.Sleep(time.Second)
		verify(nil, 3)
	})
}

func TestRotationAndFailedRefreshCooldown(t *testing.T) {
	t.Parallel()
	oldKey, newKey := rsaKey(t), rsaKey(t)
	oldSet := document(t, josetest.Key{Key: oldKey.Public(), KeyID: "old"})
	newSet := document(t, josetest.Key{Key: newKey.Public(), KeyID: "new"})
	oldToken := signed(t, zlynauth.RS256, oldKey, "old", "")
	newToken := signed(t, zlynauth.RS256, newKey, "new", "")
	synctest.Test(t, func(t *testing.T) {
		current, lookups := oldSet, 0
		set := serve(func(*http.Request) (*http.Response, error) {
			lookups++
			return response(current), nil
		})
		verify := func(token string, want error, calls int) {
			t.Helper()
			_, err := set.Verify(t.Context(), token, Algorithms(), IDToken)
			if !errors.Is(err, want) || calls != lookups {
				t.Fatalf("got %v after %d lookups, want %v after %d", err, lookups, want, calls)
			}
		}
		verify(oldToken, nil, 1)
		verify(newToken, ErrInvalid, 2)
		verify(newToken, ErrInvalid, 2)
		current = "invalid document"
		time.Sleep(time.Second)
		verify(newToken, ErrUnavailable, 3)
		verify(newToken, ErrUnavailable, 3)
		verify(oldToken, nil, 3)
		current = newSet
		time.Sleep(time.Second)
		verify(newToken, nil, 4)
		verify(oldToken, ErrInvalid, 4)
		current = `{"keys":[]}`
		time.Sleep(time.Second)
		verify(oldToken, ErrUnavailable, 5)
		verify(newToken, ErrUnavailable, 5)
	})
}

func TestOverBudgetRefreshRetainsFreshKeys(t *testing.T) {
	t.Parallel()
	key := ecKey(t, elliptic.P256())
	doc := document(t, josetest.Key{Key: key.Public(), KeyID: "active"})
	set := serve(func(*http.Request) (*http.Response, error) { return response(doc), nil })
	token := signed(t, zlynauth.ES256, key, "active", "")
	if _, err := set.Verify(t.Context(), token, Algorithms(), IDToken); err != nil {
		t.Fatal(err)
	}
	doc = `{"keys":[` + strings.Repeat(`{},`, maxPublishedKeys) + `{}]}`
	if _, err := set.Verify(t.Context(), signed(t, zlynauth.ES256, key, "other", ""), Algorithms(), IDToken); !errors.Is(err, ErrUnavailable) {
		t.Errorf("over-budget refresh: %v", err)
	}
	if _, err := set.Verify(t.Context(), token, Algorithms(), IDToken); err != nil {
		t.Errorf("previously published key: %v", err)
	}
}

func TestUnusableKeySets(t *testing.T) {
	t.Parallel()
	token := signed(t, zlynauth.RS256, rsaKey(t), "", "")
	for _, raw := range []string{`null`, `{}`, `{"keys":null}`, `{"keys":{}}`, `{"Keys":[]}`,
		`{"keys":[],"keys":[]}`, `{"keys":[null]}`, `{"keys":[{"kty":"oct","k":"AQ"}]}`} {
		_, err := serveKeys(raw).Verify(t.Context(), token, Algorithms(), IDToken)
		if !errors.Is(err, ErrUnavailable) {
			t.Errorf("unusable document returned %v", err)
		}
	}
}

func TestWebKeyIDAcrossRotation(t *testing.T) {
	t.Parallel()
	oldKey, newKey := rsaKey(t), rsaKey(t)
	oldSet := document(t, josetest.Key{Key: oldKey.Public()})
	newSet := document(t, josetest.Key{Key: newKey.Public(), KeyID: "new"}, josetest.Key{Key: oldKey.Public(), Use: "enc"})
	oldToken := signed(t, zlynauth.RS256, oldKey, "", "")
	newToken := signed(t, zlynauth.RS256, newKey, "", "")
	identified := signed(t, zlynauth.RS256, newKey, "new", "")
	for _, purpose := range []Purpose{IDToken, UserInfo} {
		current := oldSet
		set := serve(func(*http.Request) (*http.Response, error) { return response(current), nil })
		if _, err := set.Verify(t.Context(), oldToken, Algorithms(), purpose); err != nil {
			t.Fatal(err)
		}
		current = newSet
		if _, err := set.Verify(t.Context(), newToken, Algorithms(), purpose); !errors.Is(err, ErrInvalid) {
			t.Errorf("purpose %d accepted missing kid after refresh: %v", purpose, err)
		}
		if _, err := set.Verify(t.Context(), identified, Algorithms(), purpose); err != nil {
			t.Fatal(err)
		}
		if _, err := set.Verify(t.Context(), newToken, Algorithms(), purpose); !errors.Is(err, ErrInvalid) {
			t.Errorf("purpose %d accepted missing kid on warm cache: %v", purpose, err)
		}
	}
}

func TestConcurrentColdAndRotatedKeys(t *testing.T) {
	t.Parallel()
	oldKey, newKey := rsaKey(t), rsaKey(t)
	oldSet, newSet := document(t, josetest.Key{Key: oldKey.Public()}), document(t, josetest.Key{Key: newKey.Public()})
	oldToken := signed(t, zlynauth.RS256, oldKey, "", "")
	newToken := signed(t, zlynauth.RS256, newKey, "", "")
	synctest.Test(t, func(t *testing.T) {
		var lookups atomic.Int32
		release := make(chan string)
		set := serve(func(*http.Request) (*http.Response, error) {
			lookups.Add(1)
			return response(<-release), nil
		})
		for i, tc := range []struct{ token, keys string }{{oldToken, oldSet}, {newToken, newSet}} {
			var wg sync.WaitGroup
			for range 12 {
				wg.Go(func() {
					if _, err := set.Verify(t.Context(), tc.token, Algorithms(), IDToken); err != nil {
						t.Errorf("verification failed: %v", err)
					}
				})
			}
			synctest.Wait()
			if int(lookups.Load()) != i+1 {
				t.Fatalf("batch %d started %d total lookups", i, lookups.Load())
			}
			release <- tc.keys
			wg.Wait()
		}
	})
}

func TestSharedRefreshWaiterLimit(t *testing.T) {
	t.Parallel()
	key := ecKey(t, elliptic.P256())
	oldKeys := document(t, josetest.Key{Key: key.Public(), KeyID: "old"})
	newKeys := document(t, josetest.Key{Key: key.Public(), KeyID: "new"})
	oldToken := signed(t, zlynauth.ES256, key, "old", "")
	newToken := signed(t, zlynauth.ES256, key, "new", "")
	synctest.Test(t, func(t *testing.T) {
		var calls atomic.Int32
		release := make(chan struct{})
		unblock := sync.OnceFunc(func() { close(release) })
		defer unblock()
		set := serve(func(*http.Request) (*http.Response, error) {
			if calls.Add(1) == 1 {
				return response(oldKeys), nil
			}
			<-release
			return response(newKeys), nil
		})
		if _, err := set.Verify(t.Context(), oldToken, Algorithms(), IDToken); err != nil {
			t.Fatal(err)
		}
		start := func(ctx context.Context, token string) <-chan error {
			done := make(chan error, 1)
			go func() {
				_, err := set.Verify(ctx, token, Algorithms(), IDToken)
				done <- err
			}()
			return done
		}
		checkImmediate := func(token string, want error) {
			t.Helper()
			done := start(t.Context(), token)
			synctest.Wait()
			select {
			case err := <-done:
				if !errors.Is(err, want) {
					t.Fatalf("verification returned %v, want %v", err, want)
				}
			default:
				t.Fatal("verification blocked on saturated refresh")
			}
		}

		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		first := start(ctx, newToken)
		synctest.Wait()
		var waiters [64]<-chan error
		for i := range waiters[:63] {
			waiters[i] = start(t.Context(), newToken)
		}
		synctest.Wait()
		checkImmediate(newToken, ErrUnavailable)
		checkImmediate(oldToken, nil)
		cancel()
		if err := <-first; !errors.Is(err, context.Canceled) {
			t.Fatalf("first caller returned %v", err)
		}
		waiters[63] = start(t.Context(), newToken)
		synctest.Wait()
		checkImmediate(newToken, ErrUnavailable)
		unblock()
		for i, waiter := range waiters {
			if err := <-waiter; err != nil {
				t.Fatalf("waiter %d returned %v", i, err)
			}
		}
		if got := calls.Load(); got != 2 {
			t.Fatalf("got %d lookups, want one cold lookup and one shared refresh", got)
		}
	})
}

func TestCancellationDuringSharedRefresh(t *testing.T) {
	t.Parallel()
	key := rsaKey(t)
	token := signed(t, zlynauth.RS256, key, "", "")
	doc := document(t, josetest.Key{Key: key.Public()})
	synctest.Test(t, func(t *testing.T) {
		var calls atomic.Int32
		release := make(chan struct{})
		set := serve(func(req *http.Request) (*http.Response, error) {
			calls.Add(1)
			select {
			case <-release:
				return response(doc), nil
			case <-req.Context().Done():
				return nil, req.Context().Err()
			}
		})
		start := func(ctx context.Context) <-chan error {
			done := make(chan error, 1)
			go func() {
				_, err := set.Verify(ctx, token, Algorithms(), IDToken)
				done <- err
			}()
			return done
		}
		fetch, cancelFetch := context.WithCancel(t.Context())
		defer cancelFetch()
		first := start(fetch)
		synctest.Wait()
		wait, cancelWait := context.WithCancel(t.Context())
		defer cancelWait()
		second := start(wait)
		third := start(t.Context())
		synctest.Wait()
		cancelWait()
		if err := <-second; !errors.Is(err, context.Canceled) || calls.Load() != 1 {
			t.Fatalf("waiting caller: %v after %d calls", err, calls.Load())
		}
		cancelFetch()
		if err := <-first; !errors.Is(err, context.Canceled) {
			t.Fatalf("fetching caller: %v", err)
		}
		close(release)
		if err := <-third; err != nil || calls.Load() != 1 {
			t.Fatalf("remaining caller: %v after %d calls", err, calls.Load())
		}
		if _, err := set.Verify(wait, token, Algorithms(), IDToken); !errors.Is(err, context.Canceled) {
			t.Errorf("pre-canceled warm cache request: %v", err)
		}
	})
}

func TestAbandonedRefreshHonorsClientTimeout(t *testing.T) {
	t.Parallel()
	key := ecKey(t, elliptic.P256())
	token := signed(t, zlynauth.ES256, key, "", "")
	doc := document(t, josetest.Key{Key: key.Public()})
	synctest.Test(t, func(t *testing.T) {
		const timeout = 12 * time.Second
		var calls atomic.Int32
		set := serve(func(req *http.Request) (*http.Response, error) {
			if calls.Add(1) == 1 {
				deadline, ok := req.Context().Deadline()
				if !ok || time.Until(deadline) != timeout {
					t.Error("shared refresh did not use the configured HTTP timeout")
				}
				<-req.Context().Done()
				return nil, req.Context().Err()
			}
			return response(doc), nil
		})
		set.client.Timeout = timeout
		ctx, cancel := context.WithCancel(t.Context())
		done := make(chan error, 1)
		go func() { _, err := set.Verify(ctx, token, Algorithms(), IDToken); done <- err }()
		synctest.Wait()
		cancel()
		if err := <-done; !errors.Is(err, context.Canceled) {
			t.Fatalf("abandoning refresh: %v", err)
		}
		time.Sleep(timeout)
		synctest.Wait()
		if _, err := set.Verify(t.Context(), token, Algorithms(), IDToken); !errors.Is(err, ErrUnavailable) ||
			!errors.Is(err, context.DeadlineExceeded) || calls.Load() != 1 {
			t.Fatalf("issuer timeout cooldown: %v after %d calls", err, calls.Load())
		}
		time.Sleep(time.Second)
		if _, err := set.Verify(t.Context(), token, Algorithms(), IDToken); err != nil || calls.Load() != 2 {
			t.Fatalf("retry after cooldown: %v after %d calls", err, calls.Load())
		}
	})
}
