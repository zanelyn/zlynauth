// Package native implements browser and device authorization for a registered public OAuth client.
// [Client.Login] and [Client.LoginDevice] return the granted credentials. For
// a later [Client.Refresh], [RefreshOptions] selects the requested scopes.
// The application owns credential storage and serializes refresh-token rotation.
package native

import (
	"context"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/zanelyn/zlynauth"
	"github.com/zanelyn/zlynauth/internal/oauthhttp"
)

// Config identifies the trusted issuer, public client registration and the resource and scopes to request.
// HTTPClient may supply a transport and timeout for issuer requests.
type Config struct {
	Issuer string
	// ClientID is the registered identifier, consisting of one or more printable ASCII bytes including spaces.
	ClientID string
	// Resource is the absolute resource indicator URI, without a fragment, sent to the issuer.
	Resource string
	// CallbackPath is the registered, escaped absolute path of the loopback redirect URI.
	// The empty value selects /callback. Login matches the escaped spelling and trailing slash exactly.
	// The path starts with a single slash and excludes queries and fragments. Decoded segments
	// must be free of dot segments, slashes, backslashes, whitespace and control characters.
	// Register distinct paths when multiple issuers omit the authorization response iss parameter.
	CallbackPath string
	Scopes       []string
	HTTPClient   *http.Client
}

// Client performs native OAuth exchanges. Create one with New.
// Applications own credential storage and rotation locking.
type Client struct {
	config Config
	issuer *url.URL
	http   *http.Client
}

// New validates the registration. Each operation discovers the configured issuer before using its endpoints.
func New(cfg Config) (*Client, error) {
	issuer := oauthhttp.ParseIssuer(cfg.Issuer)
	if issuer == nil || !oauthhttp.ValidCredential(cfg.ClientID) || !oauthhttp.ValidResourceURI(cfg.Resource) {
		return nil, errors.New("invalid native OAuth registration")
	}
	if cfg.CallbackPath == "" {
		cfg.CallbackPath = "/callback"
	}
	if !validCallbackPath(cfg.CallbackPath) {
		return nil, errors.New("invalid loopback callback path")
	}
	if !oauthhttp.ValidScopes(cfg.Scopes) {
		return nil, errors.New("invalid OAuth scope")
	}
	cfg.Scopes = slices.Clone(cfg.Scopes)
	return &Client{config: cfg, issuer: issuer, http: oauthhttp.Client(cfg.HTTPClient)}, nil
}

// Credentials holds a resource-bound bearer and an optional refresh token.
// Login, LoginDevice and Refresh return access tokens that follow the Bearer syntax in RFC 6750 section 2.1.
// Scopes lists the granted access token scopes. If the issuer omits scope, these
// operations return the scopes requested for that exchange. A nil slice means
// the request and response both omitted scope and the grant's scope is unknown.
// Each result owns its slice. Expiry counts the issuer's access token lifetime
// from the start of the token request and is zero when the issuer omits it.
// Persist each grant under its issuer, client ID and resource. Restore it only for that registration.
// Use a separate storage type with values obtained through Secret.Value and restore
// them with zlynauth.NewSecret. json.Marshal on Credentials writes "[REDACTED]" for each token.
type Credentials struct {
	AccessToken  zlynauth.Secret
	RefreshToken zlynauth.Secret
	Expiry       time.Time
	Scopes       []string
}

type tokenMetadata struct {
	oauthhttp.IssuerMetadata
	Token       string                     `json:"token_endpoint"`
	AuthMethods oauthhttp.AdvertisedValues `json:"token_endpoint_auth_methods_supported"`
	GrantTypes  oauthhttp.AdvertisedValues `json:"grant_types_supported"`
}

func discoverMetadata[T any, P oauthhttp.DiscoveryDocument[T]](ctx context.Context, c *Client) (T, error) {
	metadata, err := oauthhttp.Discover[T, P](ctx, c.http, c.config.Issuer, c.issuer)
	if err != nil {
		return metadata, issuerError(ctx, err)
	}
	return metadata, nil
}

func (m tokenMetadata) canExchange(grant string) bool {
	return oauthhttp.ValidTokenEndpoint(m.Token) && oauthhttp.SupportsClientAuthMethod(m.AuthMethods, "none") &&
		oauthhttp.SupportsGrantType(m.GrantTypes, grant)
}

func postRequest(ctx context.Context, endpoint string, form url.Values) (*http.Request, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, strings.NewReader(form.Encode()))
	if err != nil {
		return nil, ErrInvalidResponse
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	return req, nil
}

func issuerError(ctx context.Context, err error) error {
	if errors.Is(err, oauthhttp.ErrUnavailable) {
		return oauthhttp.UnavailableError(ctx, err, ErrIssuerUnavailable)
	}
	return oauthhttp.SafeError(ctx, err, ErrInvalidResponse)
}

func (c *Client) postGrant(ctx context.Context, endpoint string, form url.Values) ([]byte, int, error) {
	form.Set("client_id", c.config.ClientID)
	form.Set("resource", c.config.Resource)
	req, err := postRequest(ctx, endpoint, form)
	if err != nil {
		return nil, 0, err
	}
	if form.Get("grant_type") == deviceGrantType {
		return oauthhttp.DevicePollResponse(c.http, req)
	}
	return oauthhttp.GrantResponse(c.http, req)
}

func (c *Client) exchange(ctx context.Context, endpoint string, form url.Values, requestedScopes []string) (Credentials, error) {
	requestStart := time.Now()
	data, status, err := c.postGrant(ctx, endpoint, form)
	if err != nil {
		return Credentials{}, issuerError(ctx, err)
	}
	if oauthhttp.UnavailableStatus(status) {
		return Credentials{}, oauthhttp.UnavailableError(ctx, nil, ErrIssuerUnavailable)
	}
	if status == http.StatusBadRequest {
		switch oauthhttp.GrantErrorCode(status, data) {
		case "invalid_scope":
			return Credentials{}, ErrInvalidScope
		case "invalid_grant":
			return Credentials{}, ErrInvalidGrant
		case "server_error", "temporarily_unavailable":
			return Credentials{}, ErrIssuerUnavailable
		}
	}
	if status != http.StatusOK {
		return Credentials{}, ErrInvalidResponse
	}
	return tokenCredentials(data, requestedScopes, requestStart)
}

func tokenCredentials(data []byte, requestedScopes []string, requestStart time.Time) (Credentials, error) {
	var token struct {
		Access  string              `json:"access_token"`
		Refresh jsontext.Value      `json:"refresh_token"`
		Type    string              `json:"token_type"`
		Seconds jsontext.Value      `json:"expires_in"`
		Scopes  oauthhttp.ScopeList `json:"scope"`
		Error   jsontext.Value      `json:"error"`
		Detail  jsontext.Value      `json:"error_description"`
		URI     jsontext.Value      `json:"error_uri"`
	}
	if err := json.Unmarshal(data, &token); err != nil || token.Error != nil || token.Detail != nil || token.URI != nil ||
		!strings.EqualFold(token.Type, "Bearer") || !oauthhttp.ValidBearerToken(token.Access) {
		return Credentials{}, ErrInvalidResponse
	}
	var refresh string
	if token.Refresh != nil && (json.Unmarshal(token.Refresh, &refresh) != nil || !oauthhttp.ValidCredential(refresh)) {
		return Credentials{}, ErrInvalidResponse
	}
	var expiry time.Time
	if token.Seconds != nil {
		var seconds int64
		if token.Seconds.Kind() != '0' || json.Unmarshal(token.Seconds, &seconds) != nil || seconds < 0 || seconds > int64((time.Duration(1<<63-1))/time.Second) {
			return Credentials{}, ErrInvalidResponse
		}
		expiry = requestStart.Add(time.Duration(seconds) * time.Second)
	}
	if token.Scopes == nil && len(requestedScopes) > 0 {
		token.Scopes = slices.Clone(requestedScopes)
	}
	return Credentials{AccessToken: zlynauth.NewSecret(token.Access), RefreshToken: zlynauth.NewSecret(refresh), Expiry: expiry, Scopes: token.Scopes}, nil
}

// RefreshOptions selects the scopes for one refresh request.
type RefreshOptions struct {
	// Scopes must stay within the refresh token's original grant (RFC 6749 section 6).
	// An empty slice uses the scopes on the previous credentials unless OmitScope
	// is set. If both scope lists are empty, Refresh omits scope.
	Scopes []string
	// OmitScope omits the scope parameter, requesting the original grant's scope
	// under RFC 6749 section 6. It cannot be combined with nonempty Scopes.
	OmitScope bool
}

// Refresh exchanges a refresh token issued to this registration for this resource.
// The issuer must advertise the refresh_token grant and public token endpoint authentication (none).
// A missing refresh token or invalid scope options return a local input error before discovery.
// It retains the previous refresh token when the response omits a replacement.
// Refresh uses the scopes selected by opts without modifying creds. If the issuer omits scope
// in its response, the returned credentials carry the scopes sent in this request.
// The caller serializes rotation and replaces the stored grant only if it still
// matches the version used for the request. ErrInvalidGrant is a definitive
// rejection of that version. ErrInvalidScope rejects the requested permissions. Keep
// the stored grant on that error. An interrupted request can leave rotation uncertain.
// After fully reading a valid HTTP 200 or 400 response, Refresh returns the
// issued credentials or the issuer's rejection even if closing the body fails
// or cancels the context. An incomplete body cannot establish either outcome.
// Refresh does not retry the grant request. The HTTP transport may resend it
// if the peer explicitly reports that it did not process the request.
func (c *Client) Refresh(ctx context.Context, creds Credentials, opts RefreshOptions) (Credentials, error) {
	if creds.RefreshToken.IsZero() {
		return Credentials{}, errors.New("missing refresh token")
	}
	scopes := opts.Scopes
	if opts.OmitScope && len(scopes) != 0 {
		return Credentials{}, errors.New("cannot specify refresh scopes with OmitScope")
	}
	if !opts.OmitScope && len(scopes) == 0 {
		scopes = creds.Scopes
	}
	// Capture the request scopes before discovery and token exchange.
	scopes = slices.Clone(scopes)
	if !oauthhttp.ValidScopes(scopes) {
		return Credentials{}, errors.New("invalid refresh request scope")
	}
	m, err := discoverMetadata[tokenMetadata](ctx, c)
	if err != nil {
		return Credentials{}, err
	}
	if !m.canExchange("refresh_token") {
		return Credentials{}, ErrInvalidResponse
	}
	form := url.Values{"grant_type": {"refresh_token"}, "refresh_token": {creds.RefreshToken.Value()}}
	if len(scopes) > 0 {
		form.Set("scope", strings.Join(scopes, " "))
	}
	refreshed, err := c.exchange(ctx, m.Token, form, scopes)
	if err != nil {
		return Credentials{}, err
	}
	// RFC 6749 section 6 allows the issuer to keep the previously issued refresh
	// token in force by omitting the optional replacement from the response.
	if refreshed.RefreshToken.IsZero() {
		refreshed.RefreshToken = creds.RefreshToken
	}
	return refreshed, nil
}

// Revoke submits one token issued to this registration for revocation.
// It prefers the refresh token and uses the access token when the refresh token is absent.
// The issuer determines whether to revoke related tokens.
// When both tokens are empty, Revoke returns nil without network I/O.
// An advertised revocation endpoint must list public client authentication (none).
// With a token, Revoke returns ErrRevocationUnavailable if discovery succeeds and the issuer
// omits its revocation endpoint. A nil error with a token means the endpoint returned HTTP 200,
// which can also mean the token was already invalid. A 200 remains successful if
// cancellation occurs during response-body close. Applications own local credential deletion.
func (c *Client) Revoke(ctx context.Context, creds Credentials) error {
	token, hint := creds.RefreshToken, "refresh_token"
	if token.IsZero() {
		token, hint = creds.AccessToken, "access_token"
	}
	if token.IsZero() {
		return nil
	}
	type revocationMetadata struct {
		oauthhttp.IssuerMetadata
		Endpoint    jsontext.Value             `json:"revocation_endpoint"`
		AuthMethods oauthhttp.AdvertisedValues `json:"revocation_endpoint_auth_methods_supported"`
	}
	m, err := discoverMetadata[revocationMetadata](ctx, c)
	if err != nil {
		return err
	}
	if m.Endpoint == nil {
		return ErrRevocationUnavailable
	}
	var endpoint string
	if json.Unmarshal(m.Endpoint, &endpoint) != nil ||
		!oauthhttp.ValidEndpointURL(endpoint, "client_id", "token", "token_type_hint") || !oauthhttp.SupportsClientAuthMethod(m.AuthMethods, "none") {
		return ErrInvalidResponse
	}
	req, err := postRequest(ctx, endpoint, url.Values{
		"client_id": {c.config.ClientID}, "token": {token.Value()}, "token_type_hint": {hint},
	})
	if err != nil {
		return err
	}
	req.Header.Set("Accept", "application/json")
	// #nosec G704 -- The issuer advertised a validated HTTPS revocation endpoint.
	resp, err := c.http.Do(req)
	if err != nil {
		return oauthhttp.UnavailableError(ctx, err, ErrIssuerUnavailable)
	}
	// RFC 7009 requires the client to ignore the response body on HTTP 200.
	_ = resp.Body.Close() //nolint:errcheck // The HTTP status determines the revocation outcome.
	if oauthhttp.UnavailableStatus(resp.StatusCode) {
		return oauthhttp.UnavailableError(ctx, nil, ErrIssuerUnavailable)
	}
	if resp.StatusCode != http.StatusOK {
		return ErrInvalidResponse
	}
	return nil
}
