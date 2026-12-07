package web

import (
	"errors"
	"net/url"
	"strings"

	"github.com/zanelyn/zlynauth"
)

// ErrLogoutUnavailable means discovery did not advertise an end-session endpoint.
var ErrLogoutUnavailable = errors.New("provider logout unavailable")

// LogoutOptions selects an optional ID token hint and opaque application state.
type LogoutOptions struct {
	// IDTokenHint must come from an earlier successful Callback for this issuer
	// and client. Recover it from trusted server-side storage. Browser inputs
	// cannot establish that a token was previously verified.
	IDTokenHint zlynauth.Secret `json:"-"`
	// State is optional and can carry up to 1024 bytes when a post-logout redirect
	// is configured. The application generates it and checks it on return.
	State zlynauth.Secret `json:"-"`
}

// String redacts request parameters.
func (LogoutOptions) String() string { return "web.LogoutOptions" }

// GoString redacts request parameters in Go-syntax diagnostics.
func (o LogoutOptions) GoString() string { return o.String() }

// LogoutRequest holds an RP-initiated logout request. Treat its explicit wire
// representations as sensitive. Its zero value has no endpoint or parameters.
type LogoutRequest struct {
	endpoint    string
	clientID    string
	redirectURI string
	hint        zlynauth.Secret
	state       zlynauth.Secret
}

// String redacts the logout URL and parameters.
func (LogoutRequest) String() string { return "web.LogoutRequest" }

// GoString redacts the logout URL and parameters in Go-syntax diagnostics.
func (r LogoutRequest) GoString() string { return r.String() }

// Endpoint returns the discovered URL for a form POST, including its fixed query.
func (r LogoutRequest) Endpoint() string { return r.endpoint }

// Form returns fresh parameters for an application/x-www-form-urlencoded POST to Endpoint.
func (r LogoutRequest) Form() url.Values {
	form := make(url.Values)
	if r.endpoint == "" {
		return form
	}
	form.Set("client_id", r.clientID)
	if hint := r.hint.Value(); hint != "" {
		form.Set("id_token_hint", hint)
	}
	if r.redirectURI != "" {
		form.Set("post_logout_redirect_uri", r.redirectURI)
	}
	if state := r.state.Value(); state != "" {
		form.Set("state", state)
	}
	return form
}

// RedirectURL returns the full URL for a browser GET. It may contain the ID token and state.
func (r LogoutRequest) RedirectURL() string {
	if r.endpoint == "" {
		return ""
	}
	separator := "?"
	if _, query, ok := strings.Cut(r.endpoint, "?"); ok {
		separator = "&"
		if query == "" || strings.HasSuffix(query, "&") {
			separator = ""
		}
	}
	return r.endpoint + separator + r.Form().Encode()
}

// SupportsProviderLogout reports whether the trusted provider advertises RP-initiated logout.
func (c *Client) SupportsProviderLogout() bool { return c.provider.LogoutEndpoint() != "" }

// PrepareLogout builds a browser request without network I/O or session changes.
// A hint is optional. Applications may supply an expired token from a previously
// authenticated server-side session, including after a provider signing-key rotation.
func (c *Client) PrepareLogout(opts LogoutOptions) (LogoutRequest, error) {
	if !c.SupportsProviderLogout() {
		return LogoutRequest{}, ErrLogoutUnavailable
	}
	if state := opts.State.Value(); len(state) > 1024 || state != "" && c.postLogoutRedirectURI == "" {
		return LogoutRequest{}, errors.New("invalid post-logout state")
	}
	if hint := opts.IDTokenHint.Value(); hint != "" && !c.provider.MatchesLogoutHint(hint) {
		return LogoutRequest{}, errors.New("invalid ID token hint for logout registration")
	}
	return LogoutRequest{
		endpoint: c.provider.LogoutEndpoint(), clientID: c.registration.clientID,
		redirectURI: c.postLogoutRedirectURI, hint: opts.IDTokenHint, state: opts.State,
	}, nil
}
