package native

import (
	"errors"
	"fmt"
)

var (
	// ErrAccessDenied means the authorization server declined the authorization request.
	ErrAccessDenied = errors.New("OAuth authorization declined")
	// ErrInvalidGrant means the grant expired or the token endpoint rejected it.
	ErrInvalidGrant = errors.New("OAuth grant expired or invalid")
	// ErrInvalidScope means an issuer endpoint rejected the requested permissions with HTTP 400 invalid_scope.
	ErrInvalidScope = errors.New("OAuth scope rejected")
	// ErrRevocationUnavailable means discovery succeeded and the issuer omitted its revocation endpoint.
	ErrRevocationUnavailable = errors.New("OAuth revocation unavailable")
	// ErrDeviceAuthorizationUnavailable means the issuer does not advertise device authorization for this client.
	ErrDeviceAuthorizationUnavailable = errors.New("OAuth device authorization unavailable")
	// ErrDeviceCodeExpired means the device code expired or another poll cannot start in time.
	// It also matches ErrInvalidGrant.
	ErrDeviceCodeExpired = fmt.Errorf("OAuth device code expired: %w", ErrInvalidGrant)
	// ErrInvalidResponse means the issuer response was malformed or rejected the request.
	ErrInvalidResponse = errors.New("invalid OAuth issuer response")
	// ErrIssuerUnavailable means an issuer request failed in transit or the issuer could not serve it.
	// An HTTP client timeout also matches context.DeadlineExceeded. Caller cancellation returns ctx.Err().
	// The outcome of a grant request may be unknown.
	ErrIssuerUnavailable = errors.New("OAuth issuer unavailable")
)
