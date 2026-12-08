package resource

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

	"github.com/zanelyn/zlynauth/internal/jwks"
	"github.com/zanelyn/zlynauth/internal/oauthhttp"
)

type accessClaims struct {
	Issuer       string                `json:"iss"`
	Subject      string                `json:"sub"`
	Audience     oauthhttp.Audience    `json:"aud"`
	ID           string                `json:"jti"`
	Expiry       oauthhttp.NumericDate `json:"exp"`
	NotBefore    oauthhttp.NumericDate `json:"nbf"`
	IssuedAt     oauthhttp.NumericDate `json:"iat"`
	ClientID     string                `json:"client_id"`
	Scope        oauthhttp.ScopeList   `json:"scope"`
	GrantType    string                `json:"grant_type"`
	Grant        string                `json:"gty"`
	TokenUse     string                `json:"token_use"`
	Confirmation jsontext.Value        `json:"cnf"`
}

// VerifyAccessToken verifies an RFC 6750 bearer credential of at most 64 KiB for the configured audience
// using an RFC 9068 JWT or an active, authenticated introspection result.
// A nonempty token_use must be access or access_token. An omitted scope grants no scopes.
// Expiry is a hard deadline. Issued-at and not-before allow one minute of clock skew
// and must precede expiry when present. JWT dates require exact nanosecond precision.
// Introspection dates require JSON integers in seconds. Both use UTC years 1 through 9999.
//
// A rejected token returns [ErrInvalidToken]. Unavailable keys, a failed introspection
// request or a malformed introspection response return [ErrUnavailable].
// See [ErrClientAuthenticationRejected] for introspection authentication failures.
func (v *Verifier) VerifyAccessToken(ctx context.Context, token string) (Grant, error) {
	if err := ctx.Err(); err != nil {
		return Grant{}, err
	}
	if len(token) > jwks.MaxTokenBytes || !oauthhttp.ValidBearerToken(token) {
		return Grant{}, ErrInvalidToken
	}
	var c accessClaims
	if v.source.keys != nil {
		payload, err := v.source.keys.Verify(ctx, token, v.source.algorithms, jwks.AccessToken)
		if err != nil {
			if errors.Is(err, jwks.ErrInvalid) {
				return Grant{}, ErrInvalidToken
			}
			return Grant{}, oauthhttp.UnavailableError(ctx, err, ErrUnavailable)
		}
		if json.Unmarshal(payload, &c) != nil || c.Issuer != v.source.issuer || c.Subject == "" ||
			!c.IssuedAt.Present || !c.Expiry.Present || c.ID == "" || c.ClientID == "" {
			return Grant{}, ErrInvalidToken
		}
	} else {
		introspected, err := v.introspect(ctx, token)
		if err != nil {
			return Grant{}, err
		}
		c = introspected
	}
	if c.Confirmation != nil || !slices.Contains(c.Audience, v.resource.Audience) ||
		!oauthhttp.ValidTokenTimes(time.Now(), c.Expiry, c.IssuedAt, c.NotBefore) ||
		c.TokenUse != "" && c.TokenUse != "access" && c.TokenUse != "access_token" {
		return Grant{}, ErrInvalidToken
	}
	grant := Grant{Issuer: v.source.issuer, Subject: c.Subject, ClientID: c.ClientID, Audience: c.Audience, Expiry: c.Expiry.Time, Scopes: c.Scope}
	for _, hint := range []string{c.GrantType, c.Grant} {
		if hint != "" {
			grant.GrantTypes = append(grant.GrantTypes, hint)
		}
	}
	return grant, nil
}

func (v *Verifier) introspect(ctx context.Context, token string) (accessClaims, error) {
	if v.source.introspectionRetry.active(v.resource.ClientID) {
		return accessClaims{}, oauthhttp.UnavailableError(ctx, nil, ErrUnavailable)
	}
	select {
	case v.source.introspectionSlots <- struct{}{}:
		defer func() { <-v.source.introspectionSlots }()
	default:
		return accessClaims{}, oauthhttp.UnavailableError(ctx, nil, ErrUnavailable)
	}
	form := url.Values{"token": {token}, "token_type_hint": {"access_token"}}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, v.source.introspection, strings.NewReader(form.Encode()))
	if err != nil {
		return accessClaims{}, ErrUnavailable
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.SetBasicAuth(url.QueryEscape(v.resource.ClientID), url.QueryEscape(v.resource.ClientSecret.Value()))
	document, status, retryAfter, err := oauthhttp.IntrospectionResponse(v.source.client, req)
	// The registration shares this deadline even if this caller has canceled.
	if status == http.StatusTooManyRequests {
		v.source.introspectionRetry.observe(v.resource.ClientID, retryAfter)
	}
	if ctxErr := ctx.Err(); ctxErr != nil {
		return accessClaims{}, ctxErr
	}
	if status == http.StatusUnauthorized {
		return accessClaims{}, oauthhttp.UnavailableError(ctx, err, errors.Join(ErrUnavailable, ErrClientAuthenticationRejected))
	}
	if err != nil || status != http.StatusOK {
		return accessClaims{}, oauthhttp.UnavailableError(ctx, err, ErrUnavailable)
	}
	return decodeIntrospection(document, v.source.issuer)
}
