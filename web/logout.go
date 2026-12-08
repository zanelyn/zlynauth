package web

import (
	"errors"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/zanelyn/zlynauth"
)

// ErrLogoutUnavailable means discovery did not advertise an end-session endpoint.
var ErrLogoutUnavailable = errors.New("provider logout unavailable")

// ErrInvalidLogoutReturn identifies an invalid browser return or an unconfigured return URI.
var ErrInvalidLogoutReturn = errors.New("invalid post-logout return")

const maxLogoutStateBytes = 1024

// LogoutOptions selects an optional ID token hint and opaque application state.
type LogoutOptions struct {
	// IDTokenHint must come from an earlier successful Callback for this issuer
	// and client. Recover it from trusted server-side storage. Browser inputs
	// cannot establish that a token was previously verified.
	IDTokenHint zlynauth.Secret `json:"-"`
	// State is optional UTF-8 text of up to 1024 bytes, excluding ASCII control
	// characters. It requires a configured post-logout redirect. Encode random
	// bytes as base64url for stable form transport and check state on return.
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
	if state := opts.State.Value(); state != "" && (!validLogoutState(state) || c.postLogoutRedirectURI == "") {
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

// ParseLogoutReturn checks a GET to the configured PostLogoutRedirectURI.
// It compares the escaped path and all values of each registered query key in order,
// permitting additional parameters. An absent state yields a zero Secret and nil error.
// A supplied state must be nonempty UTF-8 text of at most 1024 bytes, free of ASCII
// control characters. ErrInvalidLogoutReturn accompanies a zero Secret on failure.
// The caller routes the trusted public origin and owns browser correlation.
// A valid navigation alone does not confirm that the provider ended its session.
func (c *Client) ParseLogoutReturn(r *http.Request) (zlynauth.Secret, error) {
	query, ok := registeredReturnQuery(c.postLogoutURI, r)
	if !ok {
		return zlynauth.Secret{}, ErrInvalidLogoutReturn
	}
	states := query["state"]
	if len(states) == 0 {
		return zlynauth.Secret{}, nil
	}
	if len(states) != 1 || !validLogoutState(states[0]) {
		return zlynauth.Secret{}, ErrInvalidLogoutReturn
	}
	return zlynauth.NewSecret(states[0]), nil
}

func validLogoutState(value string) bool {
	if value == "" || len(value) > maxLogoutStateBytes || !utf8.ValidString(value) {
		return false
	}
	for i := range len(value) {
		if value[i] < 0x20 || value[i] == 0x7f {
			return false
		}
	}
	return true
}

func registeredReturnQuery(registered *url.URL, r *http.Request) (url.Values, bool) {
	if registered == nil || r == nil || r.URL == nil || r.Method != http.MethodGet {
		return nil, false
	}
	path := registered.EscapedPath()
	if path == "" {
		path = "/"
	}
	if r.URL.EscapedPath() != path {
		return nil, false
	}
	query, err := url.ParseQuery(r.URL.RawQuery)
	if err != nil {
		return nil, false
	}
	for name, values := range registered.Query() {
		if !slices.Equal(query[name], values) {
			return nil, false
		}
	}
	return query, true
}
