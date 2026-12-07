package web

import (
	"context"
	"log/slog"
	"time"

	"github.com/zanelyn/zlynauth/internal/oidc"
)

// ErrInvalidLogoutToken identifies a rejected token or a token for another registration.
var ErrInvalidLogoutToken = oidc.ErrInvalidLogoutToken

// ErrBackChannelLogoutUnavailable means discovery did not advertise the required back-channel logout support.
var ErrBackChannelLogoutUnavailable = oidc.ErrBackChannelLogoutUnavailable

// LogoutEvent identifies the sessions targeted by a verified Logout Token.
// At least one of Subject and SessionID is present. When both are present
// the session must match both. Match within the same issuer and registration.
// Formatting the event directly with %v, %+v or %#v, or logging it with slog,
// omits its fields. Formatting an enclosing struct with an unexported
// LogoutEvent field can expose its claims.
type LogoutEvent struct {
	Issuer    string    `json:"-"`
	Subject   string    `json:"-"`
	SessionID string    `json:"-"`
	JWTID     string    `json:"-"`
	IssuedAt  time.Time `json:"-"`
	ExpiresAt time.Time `json:"-"`
}

// String redacts the logout event's claims from diagnostics.
func (LogoutEvent) String() string { return "web.LogoutEvent" }

// GoString redacts the logout event's claims from Go-syntax diagnostics.
func (e LogoutEvent) GoString() string { return e.String() }

// LogValue redacts the logout event's claims from structured logs.
func (e LogoutEvent) LogValue() slog.Value { return slog.StringValue(e.String()) }

// SupportsBackChannelLogout reports whether the provider explicitly advertises back-channel logout.
func (c *Client) SupportsBackChannelLogout() bool { return c.provider.SupportsBackChannelLogout() }

// VerifyLogoutToken authenticates a compact Logout Token for this registration.
// It accepts logout+jwt, application/logout+jwt, JWT, application/jwt or an
// omitted protected typ. Type comparisons are ASCII case-insensitive.
// The application owns replay handling and session removal. Every failure returns
// a zero event. Key retrieval failures match ErrProviderUnavailable, and caller
// cancellation or deadline expiry returns ctx.Err().
func (c *Client) VerifyLogoutToken(ctx context.Context, raw string) (LogoutEvent, error) {
	event, err := c.provider.VerifyLogoutToken(ctx, raw)
	return LogoutEvent(event), err
}
