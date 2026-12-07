package oidc

import (
	"context"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"golang.org/x/oauth2"

	"github.com/zanelyn/zlynauth"
	"github.com/zanelyn/zlynauth/internal/jwks"
	"github.com/zanelyn/zlynauth/internal/oauthhttp"
)

// Identity carries the verified issuer/subject pair and optional display claims.
type Identity struct {
	Issuer            string
	Subject           string
	Name              string
	PreferredUsername string
	Email             string
	EmailVerified     *bool
	Picture           string
}

// ErrInvalidResponse means the exchange was rejected or the response failed validation.
var ErrInvalidResponse = errors.New("invalid OIDC response")

// ErrProviderUnavailable indicates a transient failure contacting the provider.
var ErrProviderUnavailable = errors.New("OIDC provider unavailable")

// ErrClientAuthenticationRejected identifies an explicit token endpoint invalid_client response.
var ErrClientAuthenticationRejected = errors.New("OIDC client authentication rejected")

var errTokenEndpoint = errors.New("unexpected OIDC token endpoint error")

// Result carries the authenticated identity and an optional RP-initiated logout hint.
type Result struct {
	Identity
	SessionID   string          `json:"-"`
	IDTokenHint zlynauth.Secret `json:"-"`
}

// Exchange uses the registered redirect URI and the verifier and nonce from the
// initiating browser's transaction. UserInfo can supply matching profile claims.
func (p *Provider) Exchange(ctx context.Context, code, verifier, nonce string) (Result, error) {
	if code == "" || verifier == "" || nonce == "" {
		return Result{}, ErrInvalidResponse
	}
	token, err := p.exchangeCode(ctx, code, verifier)
	if err != nil {
		return Result{}, err
	}
	payload, err := p.verifyRegisteredSignature(ctx, token.IDToken, jwks.IDToken, ErrInvalidResponse)
	if err != nil {
		return Result{}, err
	}
	result, err := p.verifiedIdentity(payload, nonce, token.AccessToken)
	if err != nil {
		return Result{}, err
	}
	if p.userInfoURL != "" && len(p.oauth.Scopes) > 1 {
		p.addUserInfo(ctx, token.AccessToken, &result.Identity)
	}
	if err := ctx.Err(); err != nil {
		return Result{}, err
	}
	if p.logoutEndpoint != "" {
		result.IDTokenHint = zlynauth.NewSecret(token.IDToken)
	}
	return result, nil
}

func (p *Provider) verifyRegisteredSignature(ctx context.Context, raw string, purpose jwks.Purpose, invalid error) ([]byte, error) {
	payload, err := p.keys.Verify(ctx, raw, []zlynauth.SigningAlgorithm{p.idAlgorithm}, purpose)
	if err == nil {
		return payload, nil
	}
	if errors.Is(err, jwks.ErrUnavailable) || errors.Is(err, context.DeadlineExceeded) {
		return nil, oauthhttp.UnavailableError(ctx, err, ErrProviderUnavailable)
	}
	return nil, oauthhttp.SafeError(ctx, err, invalid)
}

func (p *Provider) verifiedIdentity(payload []byte, nonce, accessToken string) (Result, error) {
	var claims profileClaims
	if json.Unmarshal(payload, &claims) != nil || !p.registrationMatches(claims) ||
		claims["exp"] == nil || claims["iat"] == nil || !claims.validTimes(time.Now()) || claims.stringValue("nonce") != nonce {
		return Result{}, ErrInvalidResponse
	}
	if claims["at_hash"] != nil && !matchesAccessTokenHash(p.idAlgorithm, accessToken, claims.stringValue("at_hash")) {
		return Result{}, ErrInvalidResponse
	}
	sid := claims.sessionID()
	if sid == "" && p.requireLogoutSessionID {
		return Result{}, ErrInvalidResponse
	}
	identity := Identity{Issuer: p.issuer, Subject: claims.stringValue("sub")}
	claims.merge(&identity)
	return Result{Identity: identity, SessionID: sid}, nil
}

func matchesAccessTokenHash(algorithm zlynauth.SigningAlgorithm, token, claim string) bool {
	var half []byte
	switch algorithm {
	case zlynauth.RS256, zlynauth.PS256, zlynauth.ES256:
		sum := sha256.Sum256([]byte(token))
		half = sum[:len(sum)/2]
	case zlynauth.RS384, zlynauth.PS384, zlynauth.ES384:
		sum := sha512.Sum384([]byte(token))
		half = sum[:len(sum)/2]
	case zlynauth.RS512, zlynauth.PS512, zlynauth.ES512, zlynauth.Ed25519:
		sum := sha512.Sum512([]byte(token))
		half = sum[:len(sum)/2]
	default:
		return false
	}
	want := base64.RawURLEncoding.EncodeToString(half)
	return subtle.ConstantTimeCompare([]byte(want), []byte(claim)) == 1
}

func validSubject(sub string) bool {
	if len(sub) == 0 || len(sub) > 255 {
		return false
	}
	for i := range len(sub) {
		if sub[i] < 0x21 || sub[i] > 0x7e {
			return false
		}
	}
	return true
}

func (p *Provider) registrationMatches(claims profileClaims) bool {
	return validSubject(claims.stringValue("sub")) && claims.logoutEvent() == nil && p.issuerAndAudienceMatch(claims, true)
}

func (p *Provider) issuerAndAudienceMatch(claims profileClaims, requireMultiAudienceAZP bool) bool {
	audiences := claims.audiences()
	if claims.stringValue("iss") != p.issuer || !slices.Contains(audiences, p.oauth.ClientID) {
		return false
	}
	if (requireMultiAudienceAZP && len(audiences) > 1 || claims["azp"] != nil) && claims.stringValue("azp") != p.oauth.ClientID {
		return false
	}
	for _, audience := range audiences {
		if audience != p.oauth.ClientID && !slices.Contains(p.trustedAudiences, audience) {
			return false
		}
	}
	return true
}

type codeTokens struct {
	IDToken          string         `json:"id_token"`
	AccessToken      string         `json:"access_token"`
	Type             string         `json:"token_type"`
	Error            jsontext.Value `json:"error"`
	ErrorDescription jsontext.Value `json:"error_description"`
	ErrorURI         jsontext.Value `json:"error_uri"`
}

func (p *Provider) exchangeCode(ctx context.Context, code, verifier string) (codeTokens, error) {
	form := url.Values{
		"grant_type": {"authorization_code"}, "code": {code},
		"code_verifier": {verifier}, "redirect_uri": {p.oauth.RedirectURL},
	}
	if p.oauth.Endpoint.AuthStyle == oauth2.AuthStyleInParams {
		form.Set("client_id", p.oauth.ClientID)
		form.Set("client_secret", p.oauth.ClientSecret)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, p.oauth.Endpoint.TokenURL, strings.NewReader(form.Encode()))
	if err != nil {
		return codeTokens{}, ErrInvalidResponse
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if p.oauth.Endpoint.AuthStyle == oauth2.AuthStyleInHeader {
		req.SetBasicAuth(url.QueryEscape(p.oauth.ClientID), url.QueryEscape(p.oauth.ClientSecret))
	}
	body, status, err := oauthhttp.GrantResponse(p.httpClient, req)
	if err != nil {
		if errors.Is(err, oauthhttp.ErrUnavailable) || errors.Is(err, context.DeadlineExceeded) {
			return codeTokens{}, oauthhttp.UnavailableError(ctx, err, ErrProviderUnavailable)
		}
		if errors.Is(err, oauthhttp.ErrInvalidDocument) {
			return codeTokens{}, errTokenEndpoint
		}
		return codeTokens{}, oauthhttp.SafeError(ctx, err, ErrInvalidResponse)
	}
	if oauthhttp.UnavailableStatus(status) {
		return codeTokens{}, oauthhttp.UnavailableError(ctx, nil, ErrProviderUnavailable)
	}
	if status != http.StatusOK {
		switch oauthhttp.GrantErrorCode(status, body) {
		case "invalid_client":
			return codeTokens{}, ErrClientAuthenticationRejected
		case "invalid_grant":
			return codeTokens{}, ErrInvalidResponse
		case "server_error", "temporarily_unavailable":
			return codeTokens{}, ErrProviderUnavailable
		}
		return codeTokens{}, errTokenEndpoint
	}
	var token codeTokens
	if json.Unmarshal(body, &token) != nil || token.Error != nil || token.ErrorDescription != nil || token.ErrorURI != nil ||
		token.AccessToken == "" || token.IDToken == "" {
		return codeTokens{}, errTokenEndpoint
	}
	if !strings.EqualFold(token.Type, "Bearer") || !oauthhttp.ValidBearerToken(token.AccessToken) {
		return codeTokens{}, ErrInvalidResponse
	}
	return token, nil
}
