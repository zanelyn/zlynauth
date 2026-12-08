package web

import (
	"context"
	"io"
	"log/slog"
	"mime"
	"net/http"
	"net/url"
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
	Issuer string `json:"-"`
	// ClientID is the local registration against which the token was verified.
	ClientID  string    `json:"-"`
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
	if err != nil {
		return LogoutEvent{}, err
	}
	return LogoutEvent{Issuer: event.Issuer, ClientID: c.registration.clientID,
		Subject: event.Subject, SessionID: event.SessionID, JWTID: event.JWTID,
		IssuedAt: event.IssuedAt, ExpiresAt: event.ExpiresAt}, nil
}

// VerifyBackChannelLogout reads an OIDC Back-Channel Logout POST and authenticates
// its single logout_token. Only the form body supplies the token. Extension fields
// are ignored. The body limit is 256 KiB, including percent encoding.
// Set the HTTP server's ReadTimeout or a per-request read deadline to bound the time spent reading the body.
// Invalid requests match ErrInvalidLogoutToken. Every failure returns a zero event.
// The application owns the response and commits session invalidation and its replay
// receipt before acknowledging success.
func (c *Client) VerifyBackChannelLogout(r *http.Request) (LogoutEvent, error) {
	if r == nil {
		return LogoutEvent{}, ErrInvalidLogoutToken
	}
	if err := r.Context().Err(); err != nil {
		return LogoutEvent{}, err
	}
	if !c.SupportsBackChannelLogout() {
		return LogoutEvent{}, ErrBackChannelLogoutUnavailable
	}
	headers := r.Header.Values("Content-Type")
	if r.Method != http.MethodPost || len(headers) != 1 || r.Body == nil {
		return LogoutEvent{}, ErrInvalidLogoutToken
	}
	media, _, err := mime.ParseMediaType(headers[0])
	if err != nil || media != "application/x-www-form-urlencoded" {
		return LogoutEvent{}, ErrInvalidLogoutToken
	}
	const maxBodyBytes = 256 << 10
	body, err := io.ReadAll(io.LimitReader(r.Body, maxBodyBytes+1))
	if canceled := r.Context().Err(); canceled != nil {
		return LogoutEvent{}, canceled
	}
	if err != nil || len(body) > maxBodyBytes {
		return LogoutEvent{}, ErrInvalidLogoutToken
	}
	fields, err := url.ParseQuery(string(body))
	tokens := fields["logout_token"]
	if err != nil || len(tokens) != 1 || tokens[0] == "" {
		return LogoutEvent{}, ErrInvalidLogoutToken
	}
	return c.VerifyLogoutToken(r.Context(), tokens[0])
}
