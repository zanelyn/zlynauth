package web

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"net/url"

	"github.com/zanelyn/zlynauth"
	"github.com/zanelyn/zlynauth/internal/oauthhttp"
	"github.com/zanelyn/zlynauth/internal/oidc"
)

// Config identifies one confidential Web client and its trusted OpenID Provider.
type Config struct {
	Issuer       string // Exact HTTPS issuer identifier from the provider.
	ClientID     string
	ClientSecret zlynauth.Secret `json:"-"`
	RedirectURI  string          // Exact registered HTTPS callback URL. Its fixed query must omit authorization response parameters.
	AuthMethod   string          // client_secret_basic (default) or client_secret_post.
	Scopes       []string        // A nil slice defaults to openid. Explicit scopes must include openid.

	// TrustedAudiences lists additional ID token and Logout Token audiences this client trusts.
	// The token must always include ClientID in its audience.
	TrustedAudiences []string
	// IDTokenSigningAlgorithm selects the registered ID token algorithm. The default is RS256.
	IDTokenSigningAlgorithm zlynauth.SigningAlgorithm
	// UserInfoSigningAlgorithm selects signed JWT UserInfo. Its zero value selects JSON.
	// UserInfo is requested only when discovery advertises userinfo_endpoint and len(Scopes) > 1.
	UserInfoSigningAlgorithm zlynauth.SigningAlgorithm
	// PostLogoutRedirectURI is a fixed, pre-registered HTTPS destination after provider logout.
	PostLogoutRedirectURI string
	// RequireBackChannelLogoutSessionID requires advertised back-channel logout
	// and session support at discovery, and a valid sid in both ID and Logout Tokens.
	RequireBackChannelLogoutSessionID bool
	// HTTPClient optionally supplies the transport and timeout for provider
	// requests, for example to trust a private CA. Redirects are disabled.
	HTTPClient *http.Client `json:"-"`
}

// Identity identifies a verified subject at one issuer. The remaining fields
// are optional profile claims. EmailVerified is the issuer's boolean claim
// about Email, or nil when unavailable. Applications own local account binding.
type Identity struct {
	Issuer string
	// Subject contains 1 to 255 visible ASCII bytes (0x21 through 0x7e).
	Subject           string
	Name              string
	PreferredUsername string
	Email             string
	EmailVerified     *bool
	Picture           string
}

// MaxReturnToBytes is the maximum length in bytes of an application-selected sign-in destination.
const MaxReturnToBytes = 1024

// LoginOptions selects the account prompt and the destination for this sign-in.
// The zero value allows the provider to reuse an existing login.
type LoginOptions struct {
	// ReturnTo is an optional application-selected local destination or route key.
	// Begin accepts up to MaxReturnToBytes and keeps it in the server-side transaction.
	ReturnTo      zlynauth.Secret `json:"-"`
	SelectAccount bool            // Request the provider's account chooser.
}

// CallbackResult holds the verified identity and the exact ReturnTo supplied to Begin.
// The application must approve the destination before redirecting the browser.
// Formatting the result directly with %v, %+v or %#v, or logging it with slog,
// omits its fields. Formatting an enclosing struct with an unexported
// CallbackResult field can expose identity claims and SessionID.
type CallbackResult struct {
	// Identity is omitted from result JSON. Encode this field explicitly to share the verified claims.
	Identity Identity        `json:"-"`
	ReturnTo zlynauth.Secret `json:"-"`
	// SessionID is the exact sid from the verified ID token, or empty when unavailable.
	// Scope it to the issuer and this client registration when locating sessions.
	SessionID string `json:"-"`
	// IDTokenHint holds the original verified ID token when the provider advertises logout.
	// Store its Value in a protected session record bound to the issuer, client ID
	// and trust generation. Restore it with zlynauth.NewSecret for PrepareLogout.
	// JSON encoding of a Secret redacts the value. CallbackResult omits this field.
	IDTokenHint zlynauth.Secret `json:"-"`
}

// String omits private application data from diagnostics.
func (LoginOptions) String() string { return "web.LoginOptions" }

// GoString omits private application data from Go-syntax diagnostics.
func (o LoginOptions) GoString() string { return o.String() }

// String omits identity claims and private application data from diagnostics.
func (CallbackResult) String() string { return "web.CallbackResult" }

// GoString omits identity claims and private application data from Go-syntax diagnostics.
func (r CallbackResult) GoString() string { return r.String() }

// LogValue omits identity claims, private application data and the logout hint.
func (r CallbackResult) LogValue() slog.Value { return slog.StringValue(r.String()) }

var (
	// ErrProviderUnavailable indicates a provider service or connectivity failure.
	// An HTTP client timeout also matches context.DeadlineExceeded. Caller cancellation returns ctx.Err().
	ErrProviderUnavailable = oidc.ErrProviderUnavailable
	// ErrClientAuthenticationRejected means the token endpoint explicitly rejected the client registration.
	ErrClientAuthenticationRejected = oidc.ErrClientAuthenticationRejected
	// ErrReturnToTooLarge means Begin received more than MaxReturnToBytes of ReturnTo.
	ErrReturnToTooLarge = errors.New("sign-in return destination too large")
	// ErrInvalidCallback identifies a rejected callback or invalid sign-in result.
	ErrInvalidCallback = errors.New("invalid sign-in callback")
	// ErrAccessDenied means the provider declined this authorization request.
	ErrAccessDenied = errors.New("sign-in declined")
	// ErrAccountSelectionUnavailable means the provider cannot offer account selection.
	ErrAccountSelectionUnavailable = errors.New("account selection unavailable")
	// ErrTooManyTransactions means the browser or client has reached its pending sign-in limit.
	ErrTooManyTransactions = errors.New("too many pending sign-ins")
	// ErrTransactionStoreUnavailable indicates a transaction store failure, including a store-side timeout.
	ErrTransactionStoreUnavailable = errors.New("sign-in transaction store unavailable")
)

// Client handles browser sign-in and logout for one registration. Create one
// with New and reuse it across requests. Clients for the same registration can
// share pending sign-ins through WithTransactionStore.
type Client struct {
	provider              *oidc.Provider
	pending               *transactions
	registration          registration
	postLogoutRedirectURI string
}

type registration struct {
	issuer      string
	clientID    string
	redirectURI string
}

// New discovers and validates the provider. It rejects providers that require
// pushed authorization or signed request objects. The client holds up to 4,096
// pending sign-ins in process memory.
func New(ctx context.Context, cfg Config) (*Client, error) {
	provider, err := oidc.New(ctx, oidc.Config{
		Issuer: cfg.Issuer, ClientID: cfg.ClientID, ClientSecret: cfg.ClientSecret.Value(),
		RedirectURI: cfg.RedirectURI, AuthMethod: cfg.AuthMethod, Scopes: cfg.Scopes,
		TrustedAudiences: cfg.TrustedAudiences, HTTPClient: cfg.HTTPClient,
		IDTokenSigningAlgorithm: cfg.IDTokenSigningAlgorithm, UserInfoSigningAlgorithm: cfg.UserInfoSigningAlgorithm,
		PostLogoutRedirectURI:             cfg.PostLogoutRedirectURI,
		RequireBackChannelLogoutSessionID: cfg.RequireBackChannelLogoutSessionID,
	})
	if err != nil {
		return nil, err
	}
	reg := registration{issuer: cfg.Issuer, clientID: cfg.ClientID, redirectURI: cfg.RedirectURI}
	return &Client{provider: provider, pending: newTransactions(reg, nil, ""), registration: reg, postLogoutRedirectURI: cfg.PostLogoutRedirectURI}, nil
}

// WithTransactionStore returns a new client sharing the discovered provider and
// using store for its pending sign-ins. Use the same store and generation across
// instances and restarts. The generation is a non-secret identifier for a period
// of continuous trust, and can be empty. Change it when reinstating a revoked
// registration, and fence stale instances in the store. A nil store selects a
// fresh private in-memory store. The original client retains its own configuration.
func (c *Client) WithTransactionStore(store TransactionStore, generation string) *Client {
	next := *c
	next.pending = newTransactions(c.registration, store, generation)
	return &next
}

// CanSelectAccount reports whether the provider allows a select_account request.
// When discovery omits prompt support the client can request the standard prompt.
func (c *Client) CanSelectAccount() bool {
	return c.provider.CanSelectAccount()
}

// Begin sets a per-attempt browser cookie and redirects to the provider.
// On error it leaves the response status and body to the application.
func (c *Client) Begin(w http.ResponseWriter, r *http.Request, options LoginOptions) error {
	if err := r.Context().Err(); err != nil {
		return err
	}
	if len(options.ReturnTo.Value()) > MaxReturnToBytes {
		return ErrReturnToTooLarge
	}
	if options.SelectAccount && !c.CanSelectAccount() {
		return ErrAccountSelectionUnavailable
	}
	tx, err := c.pending.begin(w, r, options.ReturnTo)
	if err != nil {
		return err
	}
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Referrer-Policy", "no-referrer")
	location := c.provider.AuthURL(tx.State, tx.Nonce.Value(), tx.Verifier.Value(), options.SelectAccount)
	// #nosec G710 -- The authorization endpoint comes from the configured issuer's verified metadata.
	http.Redirect(w, r, location, http.StatusFound)
	return nil
}

// Callback verifies a GET authorization response and returns this attempt's
// identity and ReturnTo. Every error returns a zero CallbackResult.
// When multiple issuers omit iss, register a distinct redirect URI for each
// issuer and bind each exact callback route to its configured Client.
// It checks the response parameters, issuer and request context before consuming the transaction.
// Cancellation observed before consumption leaves the transaction available. See
// [TransactionStore] for cancellation during a remote commit.
// Once the store confirms consumption, Callback clears the binding even if sign-in
// fails. Call it before writing a response. The application creates its own session
// and chooses the next page.
func (c *Client) Callback(w http.ResponseWriter, r *http.Request) (CallbackResult, error) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Referrer-Policy", "no-referrer")
	if r.Method != http.MethodGet {
		return CallbackResult{}, ErrInvalidCallback
	}
	params, err := url.ParseQuery(r.URL.RawQuery)
	if err != nil || len(params["state"]) != 1 || !oauthhttp.ValidAuthorizationResult(params) ||
		!oauthhttp.ValidResponseIssuer(params, c.registration.issuer, c.provider.RequiresResponseIssuer()) {
		return CallbackResult{}, ErrInvalidCallback
	}
	if err := r.Context().Err(); err != nil {
		return CallbackResult{}, err
	}
	tx, err := c.pending.consume(w, r, params.Get("state"))
	if err != nil {
		return CallbackResult{}, err
	}
	if err := r.Context().Err(); err != nil {
		return CallbackResult{}, err
	}
	if err := responseError(params); err != nil {
		return CallbackResult{}, err
	}
	id, err := c.provider.Exchange(r.Context(), params.Get("code"), tx.Verifier.Value(), tx.Nonce.Value())
	if errors.Is(err, oidc.ErrInvalidResponse) {
		return CallbackResult{}, ErrInvalidCallback
	}
	if err != nil {
		return CallbackResult{}, err
	}
	return CallbackResult{Identity: Identity(id.Identity), ReturnTo: tx.ReturnTo, SessionID: id.SessionID, IDTokenHint: id.IDTokenHint}, nil
}

func responseError(params url.Values) error {
	if params.Has("error") {
		switch params.Get("error") {
		case "server_error", "temporarily_unavailable":
			return ErrProviderUnavailable
		case "access_denied":
			return ErrAccessDenied
		case "account_selection_required":
			return ErrAccountSelectionUnavailable
		default:
			return ErrInvalidCallback
		}
	}
	return nil
}
