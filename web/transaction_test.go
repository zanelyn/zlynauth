package web

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/zanelyn/zlynauth"
	"github.com/zanelyn/zlynauth/internal/oidc"
)

func transactionRequest(t *testing.T, cookies ...*http.Cookie) *http.Request {
	t.Helper()
	r := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "https://app.example/", nil)
	for _, cookie := range cookies {
		r.AddCookie(cookie)
	}
	return r
}

func beginTransaction(t *testing.T, store *transactions, cookies ...*http.Cookie) (loginTransaction, *http.Cookie) {
	t.Helper()
	w := httptest.NewRecorder()
	tx, err := store.begin(w, transactionRequest(t, cookies...), zlynauth.NewSecret("per-tab"))
	if err != nil {
		t.Fatal(err)
	}
	bindings := (&http.Response{Header: w.Header()}).Cookies()
	if len(bindings) != 1 {
		t.Fatalf("begin set %d cookies", len(bindings))
	}
	return tx, bindings[0]
}

func TestTransactionBrowserBinding(t *testing.T) {
	store := newTransactions(registration{}, nil, "")
	first, a := beginTransaction(t, store)
	second, b := beginTransaction(t, store) // Both tabs opened before either Set-Cookie arrived.
	if first.State == second.State || first.Nonce.Value() == second.Nonce.Value() || first.Verifier.Value() == second.Verifier.Value() ||
		a.Name == b.Name || a.Value == b.Value {
		t.Fatal("the two attempts share a credential")
	}
	if !strings.HasPrefix(a.Name, "__Host-") || !a.Secure || !a.HttpOnly || a.Path != "/" || a.Domain != "" || a.SameSite != http.SameSiteLaxMode ||
		a.MaxAge != int(transactionLifetime/time.Second) {
		t.Fatal("incorrect browser binding cookie attributes")
	}
	wrongBinding := store.cookie(first.State, b.Value, a.MaxAge)
	for _, cookies := range [][]*http.Cookie{nil, {b}, {wrongBinding}, {a, a}} {
		w := httptest.NewRecorder()
		if _, err := store.consume(w, transactionRequest(t, cookies...), first.State); !errors.Is(err, ErrInvalidCallback) {
			t.Fatalf("wrong browser binding returned %v", err)
		}
		if w.Header().Get("Set-Cookie") != "" {
			t.Fatal("unbound callback changed a browser cookie")
		}
	}
	for _, attempt := range []struct {
		tx     loginTransaction
		cookie *http.Cookie
	}{{first, a}, {second, b}} {
		w := httptest.NewRecorder()
		got, err := store.consume(w, transactionRequest(t, a, b), attempt.tx.State)
		if err != nil || got.Nonce.Value() != attempt.tx.Nonce.Value() ||
			got.Verifier.Value() != attempt.tx.Verifier.Value() || got.ReturnTo.Value() != attempt.tx.ReturnTo.Value() {
			t.Fatalf("independent transaction failed: %v", err)
		}
		cleared := (&http.Response{Header: w.Header()}).Cookies()
		if len(cleared) != 1 || cleared[0].Name != attempt.cookie.Name || cleared[0].MaxAge >= 0 {
			t.Fatal("callback did not clear exactly its binding cookie")
		}
	}
}

func TestTransactionConsumedOnce(t *testing.T) {
	store := newTransactions(registration{}, nil, "")
	tx, binding := beginTransaction(t, store)
	var wg sync.WaitGroup
	var accepted atomic.Int32
	for range 32 {
		wg.Go(func() {
			_, err := store.consume(httptest.NewRecorder(), transactionRequest(t, binding), tx.State)
			if err == nil {
				accepted.Add(1)
			} else if !errors.Is(err, ErrInvalidCallback) {
				t.Errorf("unexpected callback error: %v", err)
			}
		})
	}
	wg.Wait()
	if accepted.Load() != 1 {
		t.Fatalf("accepted %d concurrent callbacks", accepted.Load())
	}
}

func TestTransactionBrowserLimitIsScopedToClient(t *testing.T) {
	first := newTransactions(registration{}, nil, "")
	var cookies []*http.Cookie
	for range maxBrowserPending {
		_, cookie := beginTransaction(t, first, cookies...)
		cookies = append(cookies, cookie)
	}
	w := httptest.NewRecorder()
	if _, err := first.begin(w, transactionRequest(t, cookies...), zlynauth.Secret{}); !errors.Is(err, ErrTooManyTransactions) {
		t.Fatalf("full browser returned %v", err)
	}
	if w.Header().Get("Set-Cookie") != "" {
		t.Fatal("full browser received a new cookie")
	}
	replacement := newTransactions(registration{}, nil, "")
	before, oldBinding := beginTransaction(t, first)
	if _, err := replacement.consume(w, transactionRequest(t, oldBinding), before.State); !errors.Is(err, ErrInvalidCallback) {
		t.Fatalf("replacement client accepted old transaction: %v", err)
	}
	tx, binding := beginTransaction(t, replacement, cookies...)
	if _, err := replacement.consume(w, transactionRequest(t, binding), tx.State); err != nil {
		t.Fatalf("replacement client rejected new transaction: %v", err)
	}
}

func TestDefaultStoreExpiresWithoutRequests(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		store, ok := newTransactions(registration{}, nil, "").store.(*memoryTransactions)
		if !ok {
			t.Fatal("default transaction store changed")
		}
		now := time.Now()
		for i, lifetime := range []time.Duration{time.Hour, time.Minute} {
			var key TransactionKey
			key.State[0] = byte(i)
			if err := store.Save(t.Context(), key, []byte("payload"), now.Add(lifetime)); err != nil {
				t.Fatal(err)
			}
		}
		time.Sleep(time.Minute)
		synctest.Wait()
		store.mu.Lock()
		survived := len(store.pending) == 1 && store.nextSweep.Equal(now.Add(time.Hour))
		store.mu.Unlock()
		if !survived {
			t.Fatal("earlier transaction survived or later cleanup was lost")
		}
		time.Sleep(59 * time.Minute)
		synctest.Wait()
		store.mu.Lock()
		defer store.mu.Unlock()
		if len(store.pending) != 0 || store.timer != nil {
			t.Fatal("idle store retained payloads or a timer after the last expiry")
		}
	})
}

func TestConsumeKeepsScheduledSweepUntilStoreIsEmpty(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		store := &memoryTransactions{pending: make(map[[32]byte]memoryTransaction)}
		now := time.Now()
		first, second := TransactionKey{}, TransactionKey{State: [32]byte{1}}
		earliest := now.Add(time.Minute)
		later := now.Add(time.Hour)
		if err := store.Save(t.Context(), first, nil, earliest); err != nil {
			t.Fatal(err)
		}
		if err := store.Save(t.Context(), second, nil, later); err != nil {
			t.Fatal(err)
		}
		checkSweep := func(want time.Time) {
			t.Helper()
			store.mu.Lock()
			defer store.mu.Unlock()
			if !store.nextSweep.Equal(want) || (store.timer == nil) != want.IsZero() {
				t.Fatalf("next sweep %v, want %v", store.nextSweep, want)
			}
		}
		if _, err := store.Consume(t.Context(), first, now); err != nil {
			t.Fatal(err)
		}
		checkSweep(earliest)
		time.Sleep(time.Minute)
		synctest.Wait()
		checkSweep(later)
		if _, err := store.Consume(t.Context(), second, time.Now()); err != nil {
			t.Fatal(err)
		}
		checkSweep(time.Time{})
	})
}

func TestMemoryStoreCanceledMutation(t *testing.T) {
	store := &memoryTransactions{pending: make(map[[32]byte]memoryTransaction)}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	key := TransactionKey{}
	deadline := time.Now().Add(time.Minute)
	if err := store.Save(ctx, key, nil, deadline); !errors.Is(err, context.Canceled) || len(store.pending) != 0 || store.timer != nil {
		t.Fatal("canceled save mutated the store", err)
	}
	if err := store.Save(t.Context(), key, []byte("pending"), deadline); err != nil {
		t.Fatal(err)
	}
	if got, err := store.Consume(ctx, key, time.Now()); !errors.Is(err, context.Canceled) || got != nil {
		t.Fatal("canceled consume returned a record", err)
	}
	if got, err := store.Consume(t.Context(), key, time.Now()); err != nil || string(got) != "pending" {
		t.Fatal("canceled consume lost the record", err)
	}
}

func TestTransactionExpirationAndCapacity(t *testing.T) {
	store := &memoryTransactions{pending: make(map[[32]byte]memoryTransaction)}
	expires := time.Now().Add(transactionLifetime)
	payload := []byte("pending")
	var key TransactionKey
	if err := store.Save(t.Context(), key, payload, expires); err != nil {
		t.Fatal(err)
	}
	payload[0] = 'x'
	got, err := store.Consume(t.Context(), key, expires.Add(-time.Nanosecond))
	if err != nil || !bytes.Equal(got, []byte("pending")) {
		t.Fatal("store lost or aliased a live payload", err)
	}
	if err := store.Save(t.Context(), key, payload, expires); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Consume(t.Context(), key, expires); !errors.Is(err, ErrInvalidCallback) {
		t.Fatal("transaction accepted at expiry", err)
	}

	// Sweep the abandoned expired entry without evicting a live transaction.
	for i := range maxClientPending {
		binary.BigEndian.PutUint64(key.State[:], uint64(i))
		expiry := expires
		if i == maxClientPending-1 {
			expiry = time.Now().Add(-time.Minute)
		}
		if err := store.Save(t.Context(), key, payload, expiry); err != nil {
			t.Fatal(err)
		}
	}
	var replacement TransactionKey
	replacement.State[0] = 1
	if err := store.Save(t.Context(), replacement, payload, expires); err != nil {
		t.Fatal("expired transaction still occupied capacity", err)
	}
	replacement.State[0]++
	if err := store.Save(t.Context(), replacement, payload, expires); !errors.Is(err, ErrTooManyTransactions) {
		t.Fatalf("full store returned %v", err)
	}
}

func TestCanceledBrowserRequests(t *testing.T) {
	store := &memoryTransactions{pending: make(map[[32]byte]memoryTransaction)}
	client := &Client{pending: newTransactions(registration{}, store, ""), provider: &oidc.Provider{}}
	ctx, cancel := context.WithCancelCause(t.Context())
	cancel(errors.New("private request cancellation detail"))
	w := httptest.NewRecorder()
	err := client.Begin(w, transactionRequest(t).WithContext(ctx), LoginOptions{})
	if !errors.Is(err, context.Canceled) || len(store.pending) != 0 || len(w.Header()) != 0 {
		t.Fatalf("canceled Begin created a transaction or response, error: %v", err)
	}

	tx, cookie := beginTransaction(t, client.pending)
	r := transactionRequest(t, cookie)
	r.URL.RawQuery = url.Values{"state": {tx.State}, "error": {"access_denied"}}.Encode()
	id, err := client.Callback(w, r.WithContext(ctx))
	if !errors.Is(err, context.Canceled) || err.Error() != context.Canceled.Error() || !reflect.ValueOf(id).IsZero() {
		t.Fatal("canceled callback did not return a sanitized cancellation")
	}
	if w.Header().Get("Set-Cookie") != "" {
		t.Fatal("canceled callback cleared the binding")
	}
	if _, err := client.Callback(httptest.NewRecorder(), r); !errors.Is(err, ErrAccessDenied) {
		t.Fatalf("canceled callback lost its pending transaction: %v", err)
	}
}

func TestBrowserErrorsDoNotEchoInputs(t *testing.T) {
	client := &Client{pending: newTransactions(registration{}, nil, ""), provider: &oidc.Provider{}}
	const private = "private-provider-supplied-detail"
	for _, test := range []struct {
		responseError string
		want          error
	}{
		{"access_denied", ErrAccessDenied},
		{"server_error", ErrProviderUnavailable},
		{"temporarily_unavailable", ErrProviderUnavailable},
		{"invalid_client", ErrInvalidCallback},
		{private + " extension", ErrInvalidCallback},
	} {
		tx, cookie := beginTransaction(t, client.pending)
		r := transactionRequest(t, cookie)
		r.URL.RawQuery = url.Values{
			"state": {tx.State}, "error": {test.responseError},
			"error_description": {private}, "error_uri": {"https://id.example/" + private},
		}.Encode()
		w := httptest.NewRecorder()
		id, err := client.Callback(w, r)
		if !errors.Is(err, test.want) || !reflect.ValueOf(id).IsZero() {
			t.Fatal("issuer error returned an unexpected result")
		}
		if strings.Contains(err.Error(), private) || strings.Contains(err.Error(), cookie.Value) ||
			w.Body.Len() != 0 || w.Header().Get("Location") != "" {
			t.Fatal("callback reflected provider or browser input")
		}
		r.URL.RawQuery = url.Values{"state": {tx.State}, "error": {"access_denied"}}.Encode()
		if _, err := client.Callback(httptest.NewRecorder(), r); !errors.Is(err, ErrInvalidCallback) {
			t.Fatal("issuer error left a usable transaction")
		}
	}
}
