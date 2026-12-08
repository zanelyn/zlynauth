// Package resource validates Bearer access tokens for an OAuth protected resource.
// HTTP handlers can extract a redacted credential with [ParseBearerHeader],
// pass its Value to [Verifier.VerifyAccessToken], and build challenges with [BearerChallenge].
// The application checks the granted scopes and its local authorization policy.
package resource

import (
	"context"
	"encoding/json/v2"
	"errors"
	"net/http"
	"net/url"
	"slices"
	"time"

	"github.com/zanelyn/zlynauth"
	"github.com/zanelyn/zlynauth/internal/jwks"
	"github.com/zanelyn/zlynauth/internal/oauthhttp"
)

// JWKS and Introspection select RFC 9068 signature verification or RFC 7662 introspection.
const (
	JWKS          = "jwks"
	Introspection = "introspect"
)

// ErrInvalidToken indicates a credential failed validation for the configured resource.
var ErrInvalidToken = errors.New("invalid access token")

// ErrUnavailable indicates that verification could not obtain a trusted result.
// An HTTP client timeout also matches context.DeadlineExceeded. Caller cancellation returns ctx.Err().
var ErrUnavailable = errors.New("access token verifier unavailable")

// ErrClientAuthenticationRejected identifies an HTTP 401 from the introspection
// endpoint. The returned verification error matches both this sentinel and [ErrUnavailable].
var ErrClientAuthenticationRejected = errors.New("introspection client authentication rejected")

// IssuerConfig selects the HTTPS issuer and validation mode. HTTPClient supplies
// an optional trusted transport and timeout for discovery and verification.
type IssuerConfig struct {
	Issuer     string
	Mode       string
	HTTPClient *http.Client

	// AccessTokenSigningAlgorithms restricts the algorithms accepted in JWKS mode.
	// Nil selects all ten supported algorithms (RS, ES, PS and Ed25519). An explicit list
	// must be nonempty and contain distinct supported values. Omit it for introspection.
	AccessTokenSigningAlgorithms []zlynauth.SigningAlgorithm

	// MaxConcurrentIntrospections limits in-flight requests across all verifiers
	// created from the discovered issuer. Zero selects 16. Positive values apply
	// only to introspection mode.
	MaxConcurrentIntrospections int
}

// Validate checks the issuer identifier and mode without network I/O.
func (cfg IssuerConfig) Validate() error {
	_, err := cfg.validate()
	return err
}

func (cfg IssuerConfig) validate() (*url.URL, error) {
	issuer := oauthhttp.ParseIssuer(cfg.Issuer)
	if issuer == nil || cfg.Mode != JWKS && cfg.Mode != Introspection {
		return nil, errors.New("invalid resource issuer configuration")
	}
	if cfg.MaxConcurrentIntrospections < 0 || cfg.Mode == JWKS && cfg.MaxConcurrentIntrospections != 0 {
		return nil, errors.New("introspection concurrency limit requires introspection mode and a nonnegative value")
	}
	if algs := cfg.AccessTokenSigningAlgorithms; algs != nil {
		if cfg.Mode != JWKS || len(algs) == 0 {
			return nil, errors.New("access token signing algorithms require JWKS mode and a nonempty list")
		}
		for i, alg := range algs {
			if !jwks.Supported(alg) || slices.Contains(algs[:i], alg) {
				return nil, errors.New("unknown or duplicate access token signing algorithm")
			}
		}
	}
	return issuer, nil
}

// Config binds one verifier to an exact audience identifier. Introspection
// requires client_secret_basic credentials registered for this resource. The
// client ID and secret must each be nonempty and contain only printable ASCII.
type Config struct {
	Audience     string
	ClientID     string
	ClientSecret zlynauth.Secret
}

// Validate checks a resource registration for the specified mode without network I/O.
func (cfg Config) Validate(mode string) error {
	if cfg.Audience != "" {
		switch mode {
		case JWKS:
			if cfg.ClientID == "" && cfg.ClientSecret.IsZero() {
				return nil
			}
		case Introspection:
			if oauthhttp.ValidCredential(cfg.ClientID) && oauthhttp.ValidCredential(cfg.ClientSecret.Value()) {
				return nil
			}
		}
	}
	return errors.New("invalid resource registration")
}

// Issuer pins a discovered issuer and its endpoints. Verifiers created from one
// Issuer share its bounded key cache or its configured introspection capacity.
// Excess introspection requests return ErrUnavailable immediately. Introspection
// verifiers with the same client ID share the Retry-After deadline from HTTP 429.
// During that interval (at most one minute), verification returns ErrUnavailable immediately.
// Discover again to start a new trust lifetime.
type Issuer struct {
	issuer             string
	mode               string
	client             *http.Client
	keys               *jwks.Set
	algorithms         []zlynauth.SigningAlgorithm
	introspection      string
	introspectionSlots chan struct{}
	introspectionRetry *introspectionBackoffs
}

// An empty discoveryEndpoint denotes omission. An advertised endpoint must
// be a nonempty JSON string.
type discoveryEndpoint string

func (e *discoveryEndpoint) UnmarshalJSON(data []byte) error {
	var value string
	if json.Unmarshal(data, &value) != nil || value == "" {
		return errors.New("invalid issuer endpoint")
	}
	*e = discoveryEndpoint(value)
	return nil
}

// Discover retrieves metadata for the configured issuer and checks the selected
// validation method. The selected mode requires its corresponding endpoint.
// Each advertised JWKS and introspection endpoint must be a valid HTTPS URL,
// and a fixed introspection query cannot use parameters owned by the client.
// An advertised introspection authentication method list must be nonempty and
// must include client_secret_basic in introspection mode. An omitted list is accepted.
// Discover sends no resource credentials. JWKS are loaded on demand.
func Discover(ctx context.Context, cfg IssuerConfig) (*Issuer, error) {
	issuerURL, err := cfg.validate()
	if err != nil {
		return nil, err
	}
	client := oauthhttp.Client(cfg.HTTPClient)
	type resourceMetadata struct {
		oauthhttp.IssuerMetadata
		JWKS          discoveryEndpoint          `json:"jwks_uri"`
		Introspection discoveryEndpoint          `json:"introspection_endpoint"`
		AuthMethods   oauthhttp.AdvertisedValues `json:"introspection_endpoint_auth_methods_supported"`
	}
	meta, err := oauthhttp.Discover[resourceMetadata](ctx, client, cfg.Issuer, issuerURL)
	if err != nil {
		if errors.Is(err, oauthhttp.ErrUnavailable) {
			return nil, oauthhttp.UnavailableError(ctx, err, ErrUnavailable)
		}
		return nil, err
	}
	keyURL, introspectionURL := string(meta.JWKS), string(meta.Introspection)
	if keyURL != "" && !oauthhttp.HTTPSURL(keyURL) {
		return nil, errors.New("invalid issuer access token key endpoint")
	}
	if introspectionURL != "" && !oauthhttp.ValidEndpointURL(introspectionURL, "token", "token_type_hint", "client_id", "client_secret") {
		return nil, errors.New("invalid issuer introspection endpoint")
	}
	issuer := &Issuer{issuer: cfg.Issuer, mode: cfg.Mode, client: client}
	if cfg.Mode == JWKS {
		if keyURL == "" {
			return nil, errors.New("missing trusted access token key endpoint")
		}
		issuer.keys = jwks.New(client, keyURL)
		issuer.algorithms = slices.Clone(cfg.AccessTokenSigningAlgorithms)
		if issuer.algorithms == nil {
			issuer.algorithms = jwks.Algorithms()
		}
	} else {
		if introspectionURL == "" || meta.AuthMethods != nil && !slices.Contains(meta.AuthMethods, "client_secret_basic") {
			return nil, errors.New("issuer does not support authenticated introspection")
		}
		issuer.introspection = introspectionURL
		limit := cfg.MaxConcurrentIntrospections
		if limit == 0 {
			limit = 16
		}
		issuer.introspectionSlots = make(chan struct{}, limit)
		issuer.introspectionRetry = &introspectionBackoffs{deadlines: make(map[string]time.Time)}
	}
	return issuer, nil
}

// Verifier creates a verifier bound to a single audience. An introspection
// registration must recognize only access tokens intended for this resource.
func (i *Issuer) Verifier(cfg Config) (*Verifier, error) {
	if err := cfg.Validate(i.mode); err != nil {
		return nil, err
	}
	return &Verifier{source: i, resource: cfg}, nil
}

// Verifier validates tokens for one audience and can serve concurrent callers.
// Create one with Issuer.Verifier.
type Verifier struct {
	source   *Issuer
	resource Config
}

// Grant carries verified claims. Issuer is the exact configured issuer, including
// when an authenticated introspection response omits iss. GrantTypes holds any
// issuer-supplied grant_type and gty hints. The application decides which
// subjects, grant types and scopes may perform its operations.
// Subject may be empty and Expiry is zero when introspection omits exp.
type Grant struct {
	Issuer     string
	Subject    string
	ClientID   string
	Audience   []string
	Expiry     time.Time
	Scopes     []string
	GrantTypes []string
}

// HasScope checks for the exact, case-sensitive scope in the verified grant.
func (g Grant) HasScope(scope string) bool { return slices.Contains(g.Scopes, scope) }
