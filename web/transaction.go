package web

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/zanelyn/zlynauth"
)

const (
	transactionLifetime = 10 * time.Minute
	transactionVersion  = 1
	verifierBytes       = 32
	maxBrowserPending   = 8
)

// TransactionKey contains the digests that bind an authorization to its client
// registration and initiating browser. Both digests must match on consumption.
type TransactionKey struct {
	State   [sha256.Size]byte
	Binding [sha256.Size]byte
}

// TransactionStore persists pending browser authorizations for a client registration.
// Save stores an independent copy of the opaque, sensitive payload until expiresAt.
// Consume atomically removes and returns the exact payload only if both digests match
// and now is before expiresAt. Return ErrInvalidCallback for an absent, expired or
// unmatched transaction. A wrong binding must leave the legitimate transaction usable.
// Honor ctx before committing a mutation. If cancellation is observed before Consume
// commits, leave the transaction available. Cancellation during a remote commit or
// loss of its acknowledgement can leave the outcome unknown to the caller.
// Both methods must be safe across concurrent instances. When an issuer is revoked,
// the application must invalidate its transactions and fence stale clients.
type TransactionStore interface {
	Save(ctx context.Context, key TransactionKey, payload []byte, expiresAt time.Time) error
	Consume(ctx context.Context, key TransactionKey, now time.Time) ([]byte, error)
}

type loginTransaction struct {
	State    string
	Nonce    zlynauth.Secret
	Verifier zlynauth.Secret
	ReturnTo zlynauth.Secret
}

// storedTransaction is the library-owned wire format for a trusted store.
// JSON encodes ReturnTo as bytes to round-trip arbitrary Go strings.
type storedTransaction struct {
	Version     int
	Nonce       string
	Verifier    string
	RedirectURI string
	ReturnTo    []byte `json:",omitempty"`
}

type transactions struct {
	cookiePrefix string
	redirectURI  string
	store        TransactionStore
}

func newTransactions(reg registration, store TransactionStore, generation string) *transactions {
	var namespace string
	if store == nil {
		store = &memoryTransactions{pending: make(map[[sha256.Size]byte]memoryTransaction)}
		namespace = rand.Text()
	} else {
		// Encode each registration field separately. Client secret rotation keeps active
		// transactions in the same namespace.
		fields := url.Values{"issuer": {reg.issuer}, "client_id": {reg.clientID}, "redirect_uri": {reg.redirectURI}, "generation": {generation}}
		sum := sha256.Sum256([]byte(fields.Encode()))
		namespace = base64.RawURLEncoding.EncodeToString(sum[:])
	}
	return &transactions{cookiePrefix: "__Host-zlynauth-" + namespace + "-", redirectURI: reg.redirectURI, store: store}
}

func (s *transactions) key(state, binding string) TransactionKey {
	return TransactionKey{State: sha256.Sum256([]byte(s.cookiePrefix + state)), Binding: sha256.Sum256([]byte(binding))}
}

func (s *transactions) begin(w http.ResponseWriter, r *http.Request, returnTo zlynauth.Secret) (loginTransaction, error) {
	browserPending := 0
	for _, cookie := range r.Cookies() {
		if strings.HasPrefix(cookie.Name, s.cookiePrefix) {
			browserPending++
		}
	}
	if browserPending >= maxBrowserPending {
		return loginTransaction{}, ErrTooManyTransactions
	}

	var verifier [verifierBytes]byte
	rand.Read(verifier[:])
	tx := loginTransaction{
		State: rand.Text(),
		Nonce: zlynauth.NewSecret(rand.Text()), Verifier: zlynauth.NewSecret(base64.RawURLEncoding.EncodeToString(verifier[:])),
		ReturnTo: returnTo,
	}
	binding := rand.Text()
	serialized, err := json.Marshal(storedTransaction{Version: transactionVersion, Nonce: tx.Nonce.Value(), Verifier: tx.Verifier.Value(),
		RedirectURI: s.redirectURI, ReturnTo: []byte(tx.ReturnTo.Value())})
	if err != nil {
		return loginTransaction{}, errors.New("encode sign-in transaction")
	}
	if err := s.store.Save(r.Context(), s.key(tx.State, binding), serialized, time.Now().Add(transactionLifetime)); err != nil {
		return loginTransaction{}, storeError(r.Context(), err)
	}
	http.SetCookie(w, s.cookie(tx.State, binding, int(transactionLifetime/time.Second)))
	return tx, nil
}

func (s *transactions) consume(w http.ResponseWriter, r *http.Request, state string) (loginTransaction, error) {
	cookies := r.CookiesNamed(s.cookiePrefix + state)
	if state == "" || len(cookies) != 1 || cookies[0].Value == "" {
		return loginTransaction{}, ErrInvalidCallback
	}
	record, err := s.store.Consume(r.Context(), s.key(state, cookies[0].Value), time.Now())
	if err != nil {
		return loginTransaction{}, storeError(r.Context(), err)
	}
	http.SetCookie(w, s.cookie(state, "", -1))
	var tx storedTransaction
	if err := json.Unmarshal(record, &tx); err != nil || tx.Version != transactionVersion || tx.Nonce == "" || !validStoredVerifier(tx.Verifier) ||
		tx.RedirectURI != s.redirectURI || len(tx.ReturnTo) > MaxReturnToBytes {
		return loginTransaction{}, ErrInvalidCallback
	}
	return loginTransaction{Nonce: zlynauth.NewSecret(tx.Nonce), Verifier: zlynauth.NewSecret(tx.Verifier), ReturnTo: zlynauth.NewSecret(string(tx.ReturnTo))}, nil
}

// The v1 writer encodes exactly 32 bytes. Check both lengths because the
// base64 decoder skips CR and LF even in strict mode.
func validStoredVerifier(verifier string) bool {
	if len(verifier) != base64.RawURLEncoding.EncodedLen(verifierBytes) {
		return false
	}
	raw, err := base64.RawURLEncoding.Strict().DecodeString(verifier)
	return err == nil && len(raw) == verifierBytes
}

// Store drivers can include sensitive record contents in their errors.
func storeError(ctx context.Context, err error) error {
	if canceled := ctx.Err(); canceled != nil {
		return canceled
	}
	for _, public := range []error{ErrInvalidCallback, ErrTooManyTransactions} {
		if errors.Is(err, public) {
			return public
		}
	}
	return ErrTransactionStoreUnavailable
}

func (s *transactions) cookie(state, value string, maxAge int) *http.Cookie {
	return &http.Cookie{
		Name:     s.cookiePrefix + state,
		Value:    value,
		Path:     "/",
		MaxAge:   maxAge,
		Secure:   true,
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
	}
}
