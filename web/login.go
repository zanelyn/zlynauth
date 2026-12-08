package web

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"net/url"
	"sync"

	"github.com/zanelyn/zlynauth"
	"github.com/zanelyn/zlynauth/internal/oauthhttp"
	"github.com/zanelyn/zlynauth/internal/oidc"
)

// Config identifies one confidential Web client and its trusted OpenID Provider.
// The client requests optional UserInfo only when discovery advertises an endpoint
// and the registration requests more than one scope.
type Config struct {
	Issuer       string // Exact HTTPS issuer identifier from the provider.
	ClientID     string
	ClientSecret zlynauth.Secret `json:"-"`
	RedirectURI  string          // Exact registered HTTPS callback URL without dot segments. Its fixed query must omit authorization response parameters.
	AuthMethod   string          // client_secret_basic (default) or client_secret_post.
	Scopes       []string        // A nil slice defaults to openid. Explicit scopes must include openid.

	// TrustedAudiences lists additional ID token and Logout Token audiences this client trusts.
	// The token must always include ClientID in its audience.
	TrustedAudiences []string
	// IDTokenSigningAlgorithm selects the registered ID token algorithm. The default is RS256.
	IDTokenSigningAlgorithm zlynauth.SigningAlgorithm
	// UserInfoSigningAlgorithm selects signed JWT UserInfo. Its zero value selects JSON.
	UserInfoSigningAlgorithm zlynauth.SigningAlgorithm
	// PostLogoutRedirectURI is a fixed, pre-registered HTTPS destination without dot segments.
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

// MaxAppDataBytes is the maximum length in bytes of the application data for one sign-in.
const MaxAppDataBytes = 1024

// LoginOptions selects the account prompt and carries application data for one sign-in.
// The zero value allows the provider to reuse an existing login.
type LoginOptions struct {
	// AppData is optional opaque data kept in the server-side transaction.
	// Begin accepts up to MaxAppDataBytes and Callback returns its bytes unchanged on success.
	AppData       zlynauth.Secret `json:"-"`
	SelectAccount bool            // Request the provider's account chooser.
}

// CallbackResult holds the verified identity and the exact AppData supplied to Begin.
// The application interprets the data and approves any resulting redirect destination.
// Formatting the result directly with %v, %+v or %#v, or logging it with slog,
// omits its fields. Formatting an enclosing struct with an unexported
// CallbackResult field can expose identity claims and SessionID.
type CallbackResult struct {
	// Identity is omitted from result JSON. Encode this field explicitly to share the verified claims.
	Identity Identity        `json:"-"`
	AppData  zlynauth.Secret `json:"-"`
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
	// ErrAppDataTooLarge means Begin received more than MaxAppDataBytes of AppData.
	ErrAppDataTooLarge = errors.New("sign-in application data too large")
	// ErrInvalidCallback identifies a rejected callback or invalid sign-in result.
	ErrInvalidCallback = errors.New("invalid sign-in callback")
	// ErrAccessDenied means the provider declined this authorization request.
	ErrAccessDenied = errors.New("sign-in declined")
	// ErrAccountSelectionUnavailable means discovery excludes select_account or the
	// provider returned account_selection_required during this attempt.
	ErrAccountSelectionUnavailable = errors.New("account selection unavailable")
	// ErrTooManyTransactions means the request carries too many pending sign-in cookies.
	ErrTooManyTransactions = errors.New("too many pending sign-ins")
	// ErrTransactionStoreUnavailable indicates a transaction store failure, including
	// exhausted global capacity or a store-side timeout.
	ErrTransactionStoreUnavailable = errors.New("sign-in transaction store unavailable")
)

// Client handles browser sign-in and logout for one registration. Create one
// with New and reuse it across requests. Clients for the same registration can
// share pending sign-ins through WithTransactionStore.
type Client struct {
	provider              *oidc.Provider
	pending               *transactions
	registration          registration
	callbackURI           *url.URL
	postLogoutURI         *url.URL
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
	return &Client{provider: provider, pending: newTransactions(reg, nil, ""), registration: reg,
		callbackURI: oauthhttp.ParseHTTPSURL(cfg.RedirectURI), postLogoutURI: oauthhttp.ParseHTTPSURL(cfg.PostLogoutRedirectURI),
		postLogoutRedirectURI: cfg.PostLogoutRedirectURI}, nil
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

// CanRequestAccountSelection reports whether discovery permits requesting select_account.
// When discovery omits prompt support the client can request the standard prompt.
// The provider decides which interaction it can offer.
func (c *Client) CanRequestAccountSelection() bool {
	return c.provider.CanRequestAccountSelection()
}

// LoginRedirect carries a saved sign-in attempt for delivery to its initiating browser.
// Its zero value does nothing. Copies share a single delivery.
type LoginRedirect struct {
	deliver func(http.ResponseWriter, *http.Request)
}

// Redirect sets the attempt cookie and privacy headers, then sends a 302 to the provider.
// Call it on the initiating request before committing the response. Only the first
// call with a writer and request writes a response, including across copies.
func (l LoginRedirect) Redirect(w http.ResponseWriter, r *http.Request) {
	if l.deliver != nil && w != nil && r != nil {
		l.deliver(w, r)
	}
}

// String omits the authorization URL and binding cookie from diagnostics.
func (LoginRedirect) String() string { return "web.LoginRedirect" }

// GoString omits the authorization URL and binding cookie from Go-syntax diagnostics.
func (l LoginRedirect) GoString() string { return l.String() }

// LogValue omits the authorization URL and binding cookie from structured logs.
func (l LoginRedirect) LogValue() slog.Value { return slog.StringValue(l.String()) }

// Begin saves an authorization attempt for a GET request and prepares its redirect.
// On success, set any application response headers and call LoginRedirect.Redirect.
// An undelivered attempt expires after ten minutes. Every error returns a zero redirect.
func (c *Client) Begin(r *http.Request, options LoginOptions) (LoginRedirect, error) {
	if r == nil || r.Method != http.MethodGet {
		return LoginRedirect{}, errors.New("sign-in requires GET")
	}
	if err := r.Context().Err(); err != nil {
		return LoginRedirect{}, err
	}
	if len(options.AppData.Value()) > MaxAppDataBytes {
		return LoginRedirect{}, ErrAppDataTooLarge
	}
	if options.SelectAccount && !c.CanRequestAccountSelection() {
		return LoginRedirect{}, ErrAccountSelectionUnavailable
	}
	tx, cookie, err := c.pending.begin(r, options.AppData)
	if err != nil {
		return LoginRedirect{}, err
	}
	location := c.provider.AuthURL(tx.State, tx.Nonce.Value(), tx.Verifier.Value(), options.SelectAccount)
	var once sync.Once
	return LoginRedirect{deliver: func(w http.ResponseWriter, r *http.Request) {
		once.Do(func() {
			http.SetCookie(w, cookie)
			w.Header().Set("Cache-Control", "no-store")
			w.Header().Set("Referrer-Policy", "no-referrer")
			// #nosec G710 -- The authorization endpoint comes from the configured issuer's verified metadata.
			http.Redirect(w, r, location, http.StatusFound)
		})
	}}, nil
}

// Callback verifies a GET authorization response and returns this attempt's
// identity and AppData. Every error returns a zero CallbackResult.
// When multiple issuers omit iss, register a distinct redirect URI for each
// issuer and bind each exact callback route to its configured Client.
// Before consumption it checks the registered escaped path and fixed query values,
// authorization response parameters, issuer and request context. Other query
// parameters may carry protocol extensions. The deployment routes the public origin.
// Cancellation observed before consumption leaves the transaction available. See
// [TransactionStore] for cancellation during a remote commit.
// Once the store confirms consumption, Callback clears the binding even if sign-in
// fails. A nil writer returns ErrInvalidCallback before consumption.
// Call it before writing a response. The application creates its own session
// and chooses the next page.
func (c *Client) Callback(w http.ResponseWriter, r *http.Request) (CallbackResult, error) {
	if w == nil {
		return CallbackResult{}, ErrInvalidCallback
	}
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Referrer-Policy", "no-referrer")
	params, ok := registeredReturnQuery(c.callbackURI, r)
	if !ok || len(params["state"]) != 1 || !oauthhttp.ValidAuthorizationResult(params) ||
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
	return CallbackResult{Identity: Identity(id.Identity), AppData: tx.AppData, SessionID: id.SessionID, IDTokenHint: id.IDTokenHint}, nil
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
