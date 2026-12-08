package oauthhttp

import (
	"context"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
	"io"
	"mime"
	"net"
	"net/http"
	"net/http/httptrace"
	"slices"
	"sync/atomic"
)

// ErrUnavailable indicates that the issuer document could not be retrieved.
var ErrUnavailable = errors.New("issuer endpoint unavailable")

// ErrConnectTimeout identifies a timeout while dialing the issuer, before sending the grant.
var ErrConnectTimeout = errors.New("issuer connection timed out")

// ErrInvalidDocument indicates an unexpected issuer media type or an oversized response.
var ErrInvalidDocument = errors.New("invalid issuer document")

// Document fetches a JSON document using Client's redirect and body-size limits.
// It preserves the request's Accept header and defaults to application/json.
// Only HTTP 200 with a single application/json or explicitly allowed media type succeeds.
// The status is available for metadata fallback.
func Document(client *http.Client, req *http.Request, extraMediaTypes ...string) ([]byte, int, error) {
	body, status, _, err := readResponse(client, req, false, extraMediaTypes)
	if err == nil && status != http.StatusOK {
		err = ErrUnavailable
	}
	return body, status, err
}

// GrantResponse reads an OAuth grant JSON body on HTTP 200, 400 or 401.
// A successful response must have the application/json media type.
// After a complete 200 or 400 body, a close error leaves protocol validation to the caller.
// Other HTTP statuses are returned without their bodies.
func GrantResponse(client *http.Client, req *http.Request) ([]byte, int, error) {
	body, status, _, err := readResponse(client, req, true, nil)
	return body, status, err
}

// DevicePollResponse additionally recognizes a client timeout while dialing.
// net/http can replace the dial error with its overall client timeout. Once a
// connection succeeds, the same timeout can mean the grant was already sent.
func DevicePollResponse(client *http.Client, req *http.Request) ([]byte, int, error) {
	var dialing, connected atomic.Bool
	trace := &httptrace.ClientTrace{
		ConnectStart: func(_, _ string) { dialing.Store(true) },
		ConnectDone: func(_, _ string, err error) {
			if err == nil {
				connected.Store(true)
			}
		},
		GotConn: func(httptrace.GotConnInfo) { connected.Store(true) },
	}
	traced := req.WithContext(httptrace.WithClientTrace(req.Context(), trace))
	body, status, err := GrantResponse(client, traced)
	if status == 0 && req.Context().Err() == nil && errors.Is(err, context.DeadlineExceeded) && dialing.Load() && !connected.Load() {
		return nil, status, errors.Join(err, ErrConnectTimeout)
	}
	return body, status, err
}

// IntrospectionResponse reads the HTTP 200 application/json body or reports the failure status.
// For HTTP 429 it also returns the Retry-After value when exactly one is present.
func IntrospectionResponse(client *http.Client, req *http.Request) ([]byte, int, string, error) {
	body, status, header, err := readResponse(client, req, false, nil)
	if status == http.StatusTooManyRequests {
		if values := header.Values("Retry-After"); len(values) == 1 {
			return body, status, values[0], err
		}
	}
	return body, status, "", err
}

// GrantErrorCode reads an unambiguous, syntactically valid OAuth error from a rejected grant.
// The caller maps known codes to its public errors and discards all other details.
func GrantErrorCode(status int, data []byte) string {
	if status != http.StatusBadRequest && status != http.StatusUnauthorized {
		return ""
	}
	var failure struct {
		Code        string         `json:"error"`
		Description jsontext.Value `json:"error_description"`
		URI         jsontext.Value `json:"error_uri"`
		Access      jsontext.Value `json:"access_token"`
		Refresh     jsontext.Value `json:"refresh_token"`
		IDToken     jsontext.Value `json:"id_token"`
		TokenType   jsontext.Value `json:"token_type"`
		ExpiresIn   jsontext.Value `json:"expires_in"`
		Scope       jsontext.Value `json:"scope"`
		DeviceCode  jsontext.Value `json:"device_code"`
		UserCode    jsontext.Value `json:"user_code"`
		Verify      jsontext.Value `json:"verification_uri"`
		Complete    jsontext.Value `json:"verification_uri_complete"`
		Interval    jsontext.Value `json:"interval"`
	}
	if json.Unmarshal(data, &failure) != nil || !validErrorText(failure.Code) || failure.Access != nil || failure.Refresh != nil || failure.IDToken != nil ||
		failure.TokenType != nil || failure.ExpiresIn != nil || failure.Scope != nil ||
		failure.DeviceCode != nil || failure.UserCode != nil || failure.Verify != nil || failure.Complete != nil || failure.Interval != nil ||
		!validOptionalErrorField(failure.Description, validErrorText) || !validOptionalErrorField(failure.URI, validURIReference) {
		return ""
	}
	// Only explicit client authentication failure has meaning on HTTP 401.
	if status == http.StatusUnauthorized && failure.Code != "invalid_client" {
		return ""
	}
	return failure.Code
}

func validOptionalErrorField(raw jsontext.Value, valid func(string) bool) bool {
	if raw == nil {
		return true
	}
	var value string
	return raw.Kind() == '"' && json.Unmarshal(raw, &value) == nil && valid(value)
}

func readResponse(client *http.Client, req *http.Request, readGrantError bool, extraMediaTypes []string) (_ []byte, status int, _ http.Header, result error) {
	if req.Header.Get("Accept") == "" {
		req.Header.Set("Accept", "application/json")
	}
	// #nosec G704 -- Callers select the configured issuer or a validated HTTPS metadata endpoint.
	resp, err := client.Do(req)
	if err != nil {
		var op *net.OpError
		if req.Context().Err() == nil && errors.As(err, &op) && op.Op == "dial" && op.Timeout() {
			return nil, 0, nil, errors.Join(ErrConnectTimeout, sanitizedReadError(req.Context(), err))
		}
		return nil, 0, nil, sanitizedReadError(req.Context(), err)
	}
	var completeGrantBody bool
	defer func() {
		if err := resp.Body.Close(); err != nil && result == nil && !completeGrantBody {
			result = sanitizedReadError(req.Context(), err)
		}
	}()
	status = resp.StatusCode
	grantError := readGrantError && (status == http.StatusBadRequest || status == http.StatusUnauthorized)
	if status != http.StatusOK && !grantError {
		return nil, status, resp.Header, nil
	}
	if !hasJSONMediaType(resp.Header, extraMediaTypes) {
		if grantError {
			return nil, status, resp.Header, nil
		}
		return nil, status, resp.Header, ErrInvalidDocument
	}
	data, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, status, resp.Header, sanitizedReadError(req.Context(), err)
	}
	if readGrantError && (status == http.StatusOK || status == http.StatusBadRequest) {
		if int64(len(data)) < resp.ContentLength {
			return nil, status, resp.Header, sanitizedReadError(req.Context(), io.ErrUnexpectedEOF)
		}
		completeGrantBody = true
	}
	return data, status, resp.Header, nil
}

func hasJSONMediaType(header http.Header, extraMediaTypes []string) bool {
	values := header.Values("Content-Type")
	if len(values) != 1 {
		return false
	}
	mediaType, _, err := mime.ParseMediaType(values[0])
	return err == nil && (mediaType == "application/json" || slices.Contains(extraMediaTypes, mediaType))
}

func sanitizedReadError(ctx context.Context, err error) error {
	var size *http.MaxBytesError
	if errors.As(err, &size) {
		return SafeError(ctx, err, ErrInvalidDocument)
	}
	return UnavailableError(ctx, err, ErrUnavailable)
}

// UnavailableError classifies a failed issuer request without exposing upstream details.
// Caller cancellation takes precedence. An HTTP timeout also matches DeadlineExceeded.
func UnavailableError(ctx context.Context, err, category error) error {
	if ctxErr := ctx.Err(); ctxErr != nil {
		return ctxErr
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return errors.Join(category, context.DeadlineExceeded)
	}
	return category
}

// SafeError preserves cancellation and deadlines while dropping private upstream diagnostics.
func SafeError(ctx context.Context, err, fallback error) error {
	if ctxErr := ctx.Err(); ctxErr != nil {
		return ctxErr
	}
	switch {
	case errors.Is(err, context.Canceled):
		return context.Canceled
	case errors.Is(err, context.DeadlineExceeded):
		return context.DeadlineExceeded
	default:
		return fallback
	}
}

// UnavailableStatus identifies a timeout, throttling or a server failure on a grant request.
func UnavailableStatus(status int) bool {
	return status == http.StatusRequestTimeout || status == http.StatusTooManyRequests || status >= 500 && status < 600
}
