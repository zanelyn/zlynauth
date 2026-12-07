package oidc

import (
	"context"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
	"time"

	"github.com/zanelyn/zlynauth/internal/jwks"
)

// ErrInvalidLogoutToken identifies an invalid signed Logout Token.
var ErrInvalidLogoutToken = errors.New("invalid back-channel logout token")

// ErrBackChannelLogoutUnavailable means the provider does not advertise the required capability.
var ErrBackChannelLogoutUnavailable = errors.New("back-channel logout unavailable")

// LogoutEvent contains the verified Logout Token claims.
type LogoutEvent struct {
	Issuer    string
	Subject   string
	SessionID string
	JWTID     string
	IssuedAt  time.Time
	ExpiresAt time.Time
}

func (c profileClaims) logoutEvent() jsontext.Value {
	var events map[string]jsontext.Value
	if c["events"].Kind() != jsontext.KindBeginObject || json.Unmarshal(c["events"], &events) != nil {
		return nil
	}
	return events["http://schemas.openid.net/event/backchannel-logout"]
}

func (c profileClaims) sessionID() string {
	sid := c.stringValue("sid")
	for i := range len(sid) {
		if sid[i] < 0x20 || sid[i] > 0x7e {
			return ""
		}
	}
	return sid
}

// SupportsBackChannelLogout reports whether discovery explicitly advertised support.
func (p *Provider) SupportsBackChannelLogout() bool { return p.backChannelLogout }

// VerifyLogoutToken authenticates a back-channel logout notification for this registration.
func (p *Provider) VerifyLogoutToken(ctx context.Context, raw string) (LogoutEvent, error) {
	if err := ctx.Err(); err != nil {
		return LogoutEvent{}, err
	}
	if !p.SupportsBackChannelLogout() {
		return LogoutEvent{}, ErrBackChannelLogoutUnavailable
	}
	payload, err := p.verifyRegisteredSignature(ctx, raw, jwks.LogoutToken, ErrInvalidLogoutToken)
	if err != nil {
		return LogoutEvent{}, err
	}
	event, err := p.logoutClaims(payload, time.Now())
	if ctxErr := ctx.Err(); ctxErr != nil {
		return LogoutEvent{}, ctxErr
	}
	return event, err
}

func (p *Provider) logoutClaims(payload []byte, now time.Time) (LogoutEvent, error) {
	var claims profileClaims
	if json.Unmarshal(payload, &claims) != nil || !p.issuerAndAudienceMatch(claims, false) ||
		claims.logoutEvent().Kind() != jsontext.KindBeginObject || claims["nonce"] != nil {
		return LogoutEvent{}, ErrInvalidLogoutToken
	}
	iat, exp, valid := claims.tokenTimes(now)
	jti := claims.stringValue("jti")
	if !valid || !iat.Present || !exp.Present || jti == "" {
		return LogoutEvent{}, ErrInvalidLogoutToken
	}
	sub, sid := claims.stringValue("sub"), claims.sessionID()
	if claims["sub"] != nil && !validSubject(sub) ||
		sid == "" && (claims["sid"] != nil || sub == "" || p.requireLogoutSessionID) {
		return LogoutEvent{}, ErrInvalidLogoutToken
	}
	return LogoutEvent{Issuer: p.issuer, Subject: sub, SessionID: sid, JWTID: jti, IssuedAt: iat.Time, ExpiresAt: exp.Time}, nil
}
