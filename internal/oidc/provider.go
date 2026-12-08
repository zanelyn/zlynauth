// Package oidc implements a confidential Web client's exchange with one trusted issuer.
package oidc

import (
	"context"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
	"net/http"
	"net/url"
	"slices"
	"strings"

	"golang.org/x/oauth2"

	"github.com/zanelyn/zlynauth"
	"github.com/zanelyn/zlynauth/internal/jwks"
	"github.com/zanelyn/zlynauth/internal/oauthhttp"
)

// Config describes the client's registration and outbound HTTP transport.
type Config struct {
	Issuer                            string
	ClientID                          string
	ClientSecret                      string
	RedirectURI                       string
	AuthMethod                        string
	Scopes                            []string
	TrustedAudiences                  []string
	HTTPClient                        *http.Client
	IDTokenSigningAlgorithm           zlynauth.SigningAlgorithm
	UserInfoSigningAlgorithm          zlynauth.SigningAlgorithm
	PostLogoutRedirectURI             string
	RequireBackChannelLogoutSessionID bool
}

// Provider owns the discovered endpoints, client registration and signing key cache.
type Provider struct {
	userInfoURL                string
	keys                       *jwks.Set
	idAlgorithm                zlynauth.SigningAlgorithm
	infoAlgorithm              zlynauth.SigningAlgorithm
	logoutEndpoint             string
	httpClient                 *http.Client
	oauth                      oauth2.Config
	issuer                     string
	trustedAudiences           []string
	requiresIssuer             bool
	canRequestAccountSelection bool
	backChannelLogout          bool
	requireLogoutSessionID     bool
}

// New discovers and validates the issuer before any credential-bearing request.
func New(ctx context.Context, cfg Config) (*Provider, error) {
	if cfg.IDTokenSigningAlgorithm == "" {
		cfg.IDTokenSigningAlgorithm = zlynauth.RS256
	}
	if !jwks.Supported(cfg.IDTokenSigningAlgorithm) || cfg.UserInfoSigningAlgorithm != "" && !jwks.Supported(cfg.UserInfoSigningAlgorithm) {
		return nil, errors.New("unsupported registered signing algorithm")
	}
	if !validReturnURI(cfg.RedirectURI, "code", "state", "error", "error_description", "error_uri", "iss") {
		return nil, errors.New("invalid registered redirect URI")
	}
	if cfg.PostLogoutRedirectURI != "" && !validReturnURI(cfg.PostLogoutRedirectURI, "state") {
		return nil, errors.New("invalid registered post-logout redirect URI")
	}
	if cfg.Scopes == nil {
		cfg.Scopes = []string{"openid"}
	}
	if oauthhttp.ParseIssuer(cfg.Issuer) == nil || !oauthhttp.ValidCredential(cfg.ClientID) ||
		!oauthhttp.ValidCredential(cfg.ClientSecret) || !slices.Contains(cfg.Scopes, "openid") || !oauthhttp.ValidScopes(cfg.Scopes) {
		return nil, errors.New("invalid OIDC client registration")
	}
	if cfg.AuthMethod == "" {
		cfg.AuthMethod = "client_secret_basic"
	}
	style := oauth2.AuthStyleInHeader
	switch cfg.AuthMethod {
	case "client_secret_basic":
	case "client_secret_post":
		style = oauth2.AuthStyleInParams
	default:
		return nil, errors.New("unsupported OIDC client authentication method")
	}
	client := oauthhttp.Client(cfg.HTTPClient)
	endpointURL := strings.TrimSuffix(cfg.Issuer, "/") + "/.well-known/openid-configuration"
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpointURL, nil)
	if err != nil {
		return nil, errors.New("invalid OIDC discovery URL")
	}
	raw, _, err := oauthhttp.Document(client, req)
	if ctxErr := ctx.Err(); ctxErr != nil {
		return nil, ctxErr
	}
	if err != nil {
		if errors.Is(err, oauthhttp.ErrInvalidDocument) {
			return nil, errors.New("invalid OIDC discovery metadata")
		}
		return nil, oauthhttp.UnavailableError(ctx, err, ErrProviderUnavailable)
	}
	var metadata struct {
		Issuer                   string                     `json:"issuer"`
		Authorization            string                     `json:"authorization_endpoint"`
		Token                    string                     `json:"token_endpoint"`
		UserInfo                 jsontext.Value             `json:"userinfo_endpoint"`
		JWKS                     string                     `json:"jwks_uri"`
		RequiresPAR              oauthhttp.AdvertisedBool   `json:"require_pushed_authorization_requests"`
		RequiresSignedRequest    oauthhttp.AdvertisedBool   `json:"require_signed_request_object"`
		RequiresIssuer           oauthhttp.AdvertisedBool   `json:"authorization_response_iss_parameter_supported"`
		AuthMethods              oauthhttp.AdvertisedValues `json:"token_endpoint_auth_methods_supported"`
		ResponseTypes            oauthhttp.AdvertisedValues `json:"response_types_supported"`
		ResponseModes            oauthhttp.AdvertisedValues `json:"response_modes_supported"`
		GrantTypes               oauthhttp.AdvertisedValues `json:"grant_types_supported"`
		PKCE                     oauthhttp.AdvertisedValues `json:"code_challenge_methods_supported"`
		Algorithms               jsontext.Value             `json:"id_token_signing_alg_values_supported"`
		InfoAlgorithms           jsontext.Value             `json:"userinfo_signing_alg_values_supported"`
		EndSession               jsontext.Value             `json:"end_session_endpoint"`
		Prompts                  jsontext.Value             `json:"prompt_values_supported"`
		BackChannelLogout        oauthhttp.AdvertisedBool   `json:"backchannel_logout_supported"`
		BackChannelLogoutSession oauthhttp.AdvertisedBool   `json:"backchannel_logout_session_supported"`
	}
	if json.Unmarshal(raw, &metadata) != nil || metadata.Issuer != cfg.Issuer {
		return nil, errors.New("invalid OIDC discovery metadata")
	}
	if cfg.RequireBackChannelLogoutSessionID && (!bool(metadata.BackChannelLogout) || !bool(metadata.BackChannelLogoutSession)) {
		return nil, ErrBackChannelLogoutUnavailable
	}
	var prompts []string
	if metadata.Prompts != nil && (json.Unmarshal(metadata.Prompts, &prompts) != nil || prompts == nil || slices.Contains(prompts, "")) {
		return nil, errors.New("invalid OIDC prompt values")
	}
	var endSession string
	if metadata.EndSession != nil && (json.Unmarshal(metadata.EndSession, &endSession) != nil ||
		!oauthhttp.ValidEndpointURL(endSession, "id_token_hint", "client_id", "post_logout_redirect_uri", "state", "logout_hint", "ui_locales")) {
		return nil, errors.New("invalid OIDC end-session endpoint")
	}
	var userInfo string
	if metadata.UserInfo != nil && (json.Unmarshal(metadata.UserInfo, &userInfo) != nil || !oauthhttp.ValidEndpointURL(userInfo, "access_token")) {
		return nil, errors.New("invalid OIDC endpoint")
	}
	if !oauthhttp.ValidAuthorizationEndpoint(metadata.Authorization, "nonce", "prompt", "max_age") || !oauthhttp.ValidTokenEndpoint(metadata.Token) || !oauthhttp.HTTPSURL(metadata.JWKS) {
		return nil, errors.New("invalid OIDC endpoint")
	}
	if bool(metadata.RequiresPAR) || bool(metadata.RequiresSignedRequest) ||
		!oauthhttp.SupportsClientAuthMethod(metadata.AuthMethods, cfg.AuthMethod) ||
		!slices.Contains(metadata.ResponseTypes, "code") ||
		!oauthhttp.SupportsResponseMode(metadata.ResponseModes, "query") ||
		!oauthhttp.SupportsGrantType(metadata.GrantTypes, "authorization_code") ||
		!slices.Contains(metadata.PKCE, "S256") ||
		!supportsRegistration(metadata.Algorithms, cfg.IDTokenSigningAlgorithm, false) ||
		cfg.UserInfoSigningAlgorithm != "" && !supportsRegistration(metadata.InfoAlgorithms, cfg.UserInfoSigningAlgorithm, true) {
		return nil, errors.New("OIDC issuer does not support this client registration")
	}
	endpoint := oauth2.Endpoint{AuthURL: metadata.Authorization, TokenURL: metadata.Token, AuthStyle: style}
	return &Provider{
		userInfoURL:    userInfo,
		keys:           jwks.New(client, metadata.JWKS),
		idAlgorithm:    cfg.IDTokenSigningAlgorithm,
		infoAlgorithm:  cfg.UserInfoSigningAlgorithm,
		logoutEndpoint: endSession,
		httpClient:     client,
		issuer:         cfg.Issuer,
		oauth: oauth2.Config{
			ClientID: cfg.ClientID, ClientSecret: cfg.ClientSecret, RedirectURL: cfg.RedirectURI,
			Scopes: slices.Clone(cfg.Scopes), Endpoint: endpoint,
		},
		trustedAudiences:           slices.Clone(cfg.TrustedAudiences),
		requiresIssuer:             bool(metadata.RequiresIssuer),
		canRequestAccountSelection: prompts == nil || slices.Contains(prompts, "select_account"),
		backChannelLogout:          bool(metadata.BackChannelLogout),
		requireLogoutSessionID:     cfg.RequireBackChannelLogoutSessionID,
	}, nil
}

func validReturnURI(raw string, reserved ...string) bool {
	u, err := url.Parse(raw)
	if err != nil {
		return false
	}
	// Check decoded segments, including separators encoded in the registration.
	// Keep the original spelling for the authorization, token and logout requests.
	for segment := range strings.SplitSeq(u.Path, "/") {
		if segment == "." || segment == ".." {
			return false
		}
	}
	return oauthhttp.ValidEndpointURL(raw, reserved...)
}

func supportsRegistration(raw jsontext.Value, registered zlynauth.SigningAlgorithm, allowOmitted bool) bool {
	if raw == nil {
		return allowOmitted
	}
	var algs []string
	if json.Unmarshal(raw, &algs) != nil || !slices.Contains(algs, string(registered)) {
		return false
	}
	for _, alg := range algs {
		if alg == "" {
			return false
		}
	}
	return true
}

// LogoutEndpoint returns the validated end-session URL, or empty if unadvertised.
func (p *Provider) LogoutEndpoint() string { return p.logoutEndpoint }

// RequiresResponseIssuer reports the discovered RFC 9207 authorization response capability.
func (p *Provider) RequiresResponseIssuer() bool { return p.requiresIssuer }

// CanRequestAccountSelection reports whether the issuer's metadata permits the select_account prompt.
func (p *Provider) CanRequestAccountSelection() bool { return p.canRequestAccountSelection }

// AuthURL binds the transaction's nonce and S256 challenge to the authorization request.
func (p *Provider) AuthURL(state, nonce, verifier string, selectAccount bool) string {
	opts := []oauth2.AuthCodeOption{
		oauth2.SetAuthURLParam("nonce", nonce),
		oauth2.S256ChallengeOption(verifier),
	}
	if selectAccount {
		opts = append(opts, oauth2.SetAuthURLParam("prompt", "select_account"))
	}
	return p.oauth.AuthCodeURL(state, opts...)
}
