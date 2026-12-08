package native

import (
	"context"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
	"log/slog"
	"math"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/zanelyn/zlynauth"
	"github.com/zanelyn/zlynauth/internal/oauthhttp"
)

const deviceGrantType = "urn:ietf:params:oauth:grant-type:device_code"

// DeviceAuthorization contains the instructions for a single device login.
// Read VerificationURI.Value() and UserCode.Value() when displaying them to the person authorizing the device.
// VerificationURIComplete is optional and shares the verification URI's origin.
// ExpiresAt is the local expiry of the device code and the only JSON-encoded field.
// The zero value is unusable.
type DeviceAuthorization struct {
	VerificationURI         zlynauth.Secret `json:"-"`
	UserCode                zlynauth.Secret `json:"-"`
	VerificationURIComplete zlynauth.Secret `json:"-"`
	ExpiresAt               time.Time
}

// String redacts the authorization instructions.
func (DeviceAuthorization) String() string { return "[REDACTED]" }

// GoString redacts Go-syntax diagnostics.
func (d DeviceAuthorization) GoString() string { return d.String() }

// LogValue redacts structured log output.
func (d DeviceAuthorization) LogValue() slog.Value { return slog.StringValue(d.String()) }

type deviceMetadata struct {
	tokenMetadata
	Endpoint jsontext.Value `json:"device_authorization_endpoint"`
}

func (m deviceMetadata) endpoint() (string, error) {
	var endpoint string
	if m.Endpoint != nil && (json.Unmarshal(m.Endpoint, &endpoint) != nil ||
		!oauthhttp.ValidEndpointURL(endpoint, "client_id", "client_secret", "scope", "resource", "device_code", "grant_type")) {
		return "", ErrInvalidResponse
	}
	if m.Endpoint == nil || !oauthhttp.SupportsGrantType(m.GrantTypes, deviceGrantType) {
		return "", ErrDeviceAuthorizationUnavailable
	}
	if !oauthhttp.ValidTokenEndpoint(m.Token) {
		return "", ErrInvalidResponse
	}
	if !oauthhttp.SupportsClientAuthMethod(m.AuthMethods, "none") {
		return "", ErrDeviceAuthorizationUnavailable
	}
	return endpoint, nil
}

type deviceGrant struct {
	prompt    DeviceAuthorization
	code      zlynauth.Secret
	firstPoll time.Time
	start     time.Time
	lifetime  time.Duration
	interval  time.Duration
}

func (g deviceGrant) remaining() time.Duration { return g.lifetime - time.Since(g.start) }

// LoginDevice obtains resource-bound credentials through the issuer's advertised device grant.
// The issuer must advertise public token endpoint authentication (none).
// LoginDevice returns ErrInvalidResponse before display or polling when the codes match
// or the user code contains ASCII control characters or invalid UTF-8.
// It calls display once before polling. The first polling interval starts on receipt of the device
// authorization response. Time spent displaying the instructions counts toward that interval. The callback
// must observe its context to stop its own work. LoginDevice can return on cancellation or
// expiry while display is still running. Its context lasts until the caller cancels,
// the grant expires, or LoginDevice returns. A display error stops the attempt.
// ErrDeviceAuthorizationUnavailable allows the application to offer another login method.
func (c *Client) LoginDevice(ctx context.Context, display func(context.Context, DeviceAuthorization) error) (Credentials, error) {
	if err := ctx.Err(); err != nil {
		return Credentials{}, err
	}
	if display == nil {
		return Credentials{}, errors.New("device authorization display required")
	}
	m, err := discoverMetadata[deviceMetadata](ctx, c)
	if err != nil {
		return Credentials{}, err
	}
	endpoint, err := m.endpoint()
	if err != nil {
		return Credentials{}, err
	}
	g, err := c.requestDeviceGrant(ctx, endpoint)
	if err != nil {
		return Credentials{}, err
	}
	if g.remaining() <= 0 {
		return Credentials{}, ErrDeviceCodeExpired
	}
	attempt, cancel := context.WithTimeoutCause(ctx, g.remaining(), ErrDeviceCodeExpired)
	defer cancel()
	credentials, err := c.completeDeviceGrant(attempt, m.Token, g, display)
	if ctxErr := ctx.Err(); ctxErr != nil {
		return Credentials{}, ctxErr
	}
	if err == nil {
		return credentials, nil
	}
	if g.remaining() <= 0 || errors.Is(context.Cause(attempt), ErrDeviceCodeExpired) {
		return Credentials{}, ErrDeviceCodeExpired
	}
	return Credentials{}, err
}

func (c *Client) requestDeviceGrant(ctx context.Context, endpoint string) (deviceGrant, error) {
	form := url.Values{}
	if len(c.config.Scopes) > 0 {
		form.Set("scope", strings.Join(c.config.Scopes, " "))
	}
	start := time.Now()
	data, status, err := c.postGrant(ctx, endpoint, form)
	received := time.Now()
	if ctxErr := ctx.Err(); ctxErr != nil {
		return deviceGrant{}, ctxErr
	}
	if err != nil {
		return deviceGrant{}, issuerError(ctx, err)
	}
	if status != http.StatusOK {
		return deviceGrant{}, deviceError(status, oauthhttp.GrantErrorCode(status, data))
	}
	return parseDeviceGrant(data, start, received)
}

func parseDeviceGrant(data []byte, start, received time.Time) (deviceGrant, error) {
	var wire struct {
		DeviceCode string         `json:"device_code"`
		UserCode   string         `json:"user_code"`
		Verify     string         `json:"verification_uri"`
		Complete   jsontext.Value `json:"verification_uri_complete"`
		Expires    jsontext.Value `json:"expires_in"`
		Interval   jsontext.Value `json:"interval"`
		Error      jsontext.Value `json:"error"`
		Detail     jsontext.Value `json:"error_description"`
		URI        jsontext.Value `json:"error_uri"`
	}
	if err := json.Unmarshal(data, &wire); err != nil || wire.Error != nil || wire.Detail != nil || wire.URI != nil ||
		strings.TrimSpace(wire.DeviceCode) == "" || strings.TrimSpace(wire.UserCode) == "" || wire.DeviceCode == wire.UserCode {
		return deviceGrant{}, ErrInvalidResponse
	}
	if strings.ContainsFunc(wire.UserCode, func(r rune) bool { return r < 0x20 || r == 0x7f }) {
		return deviceGrant{}, ErrInvalidResponse
	}
	verify := verificationURL(wire.Verify)
	if verify == nil {
		return deviceGrant{}, ErrInvalidResponse
	}
	lifetime := positiveSeconds(wire.Expires)
	interval := 5 * time.Second
	if wire.Interval != nil {
		interval = positiveSeconds(wire.Interval)
	}
	if lifetime == 0 || interval == 0 {
		return deviceGrant{}, ErrInvalidResponse
	}
	prompt := DeviceAuthorization{
		VerificationURI: zlynauth.NewSecret(wire.Verify), UserCode: zlynauth.NewSecret(wire.UserCode), ExpiresAt: start.Add(lifetime),
	}
	if wire.Complete != nil {
		var raw string
		if json.Unmarshal(wire.Complete, &raw) != nil {
			return deviceGrant{}, ErrInvalidResponse
		}
		complete := verificationURL(raw)
		if complete == nil {
			return deviceGrant{}, ErrInvalidResponse
		}
		if sameVerificationHost(verify.Hostname(), complete.Hostname()) && verificationPort(verify) == verificationPort(complete) {
			prompt.VerificationURIComplete = zlynauth.NewSecret(raw)
		}
	}
	return deviceGrant{prompt: prompt, code: zlynauth.NewSecret(wire.DeviceCode), start: start, lifetime: lifetime, interval: interval, firstPoll: received.Add(interval)}, nil
}

func positiveSeconds(raw jsontext.Value) time.Duration {
	seconds, err := strconv.ParseInt(string(raw), 10, 64)
	if err != nil || seconds <= 0 || seconds > math.MaxInt64/int64(time.Second) {
		return 0
	}
	return time.Duration(seconds) * time.Second
}

func verificationURL(raw string) *url.URL {
	u := oauthhttp.ParseHTTPSURL(raw)
	if u == nil {
		return nil
	}
	decoded, err := url.PathUnescape(raw)
	if err != nil || strings.Contains(decoded, "\\") || strings.IndexFunc(decoded, unicode.IsControl) >= 0 {
		return nil
	}
	return u
}

func sameVerificationHost(a, b string) bool {
	if a == b {
		return true
	}
	// Unicode case folding can equate distinct DNS names. Only ASCII hosts
	// can safely use case-insensitive comparison here.
	nonASCII := func(r rune) bool { return r > unicode.MaxASCII }
	return !strings.ContainsFunc(a, nonASCII) && !strings.ContainsFunc(b, nonASCII) && strings.EqualFold(a, b)
}

func verificationPort(u *url.URL) string {
	if port := u.Port(); port != "" {
		return strings.TrimLeft(port, "0")
	}
	return "443"
}

func deviceError(status int, code string) error {
	if oauthhttp.UnavailableStatus(status) {
		return ErrIssuerUnavailable
	}
	switch code {
	case "access_denied":
		return ErrAccessDenied
	case "expired_token":
		return ErrDeviceCodeExpired
	case "invalid_scope":
		return ErrInvalidScope
	case "invalid_grant":
		return ErrInvalidGrant
	case "server_error", "temporarily_unavailable":
		return ErrIssuerUnavailable
	default:
		return ErrInvalidResponse
	}
}

func (c *Client) completeDeviceGrant(ctx context.Context, tokenEndpoint string, g deviceGrant, display func(context.Context, DeviceAuthorization) error) (Credentials, error) {
	displayed := make(chan error, 1)
	go func() { displayed <- display(ctx, g.prompt) }()
	select {
	case <-ctx.Done():
		return Credentials{}, ctx.Err()
	case err := <-displayed:
		if err != nil {
			return Credentials{}, oauthhttp.SafeError(ctx, err, errors.New("display device authorization instructions"))
		}
	}

	form := url.Values{"grant_type": {deviceGrantType}, "device_code": {g.code.Value()}}
	interval := g.interval
	for next := g.firstPoll; next.Before(g.prompt.ExpiresAt); next = time.Now().Add(interval) {
		select {
		case <-ctx.Done():
			return Credentials{}, ctx.Err()
		case <-time.After(time.Until(next)):
		}
		if err := ctx.Err(); err != nil {
			return Credentials{}, err
		}
		if g.remaining() <= 0 {
			return Credentials{}, ErrDeviceCodeExpired
		}
		requestStart := time.Now()
		data, status, err := c.postGrant(ctx, tokenEndpoint, form)
		if err != nil {
			if errors.Is(err, oauthhttp.ErrConnectTimeout) {
				interval = increaseInterval(interval, interval)
				continue
			}
			return Credentials{}, issuerError(ctx, err)
		}
		if status == http.StatusOK {
			return tokenCredentials(data, c.config.Scopes, requestStart)
		}
		code := oauthhttp.GrantErrorCode(status, data)
		switch code {
		case "authorization_pending":
		case "slow_down":
			interval = increaseInterval(interval, 5*time.Second)
		default:
			return Credentials{}, deviceError(status, code)
		}
	}
	return Credentials{}, ErrDeviceCodeExpired
}

func increaseInterval(interval, delta time.Duration) time.Duration {
	if interval > math.MaxInt64-delta {
		return math.MaxInt64
	}
	return interval + delta
}
