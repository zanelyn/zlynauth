package oauthhttp

import (
	"context"
	"encoding/json/v2"
	"errors"
	"net/http"
	"net/url"
	"slices"
	"strings"
)

// IssuerMetadata supplies the issuer member of a role-specific discovery document.
type IssuerMetadata struct {
	Issuer string `json:"issuer"`
}

func (m *IssuerMetadata) discoveryIssuer() string { return m.Issuer }

// AdvertisedBool is a discovery boolean whose zero value also denotes omission.
type AdvertisedBool bool

// UnmarshalJSON accepts only JSON booleans.
func (v *AdvertisedBool) UnmarshalJSON(data []byte) error {
	switch string(data) {
	case "true":
		*v = true
	case "false":
		*v = false
	default:
		return errors.New("invalid issuer metadata boolean")
	}
	return nil
}

// AdvertisedValues is a nonempty list of discovery strings. Its zero value denotes omission.
type AdvertisedValues []string

// UnmarshalJSON rejects null, an empty list and non-string members.
func (v *AdvertisedValues) UnmarshalJSON(data []byte) error {
	var values []*string
	if err := json.Unmarshal(data, &values); err != nil || len(values) == 0 {
		return errors.New("invalid issuer metadata list")
	}
	decoded := make(AdvertisedValues, len(values))
	for i, value := range values {
		if value == nil {
			return errors.New("invalid issuer metadata list")
		}
		decoded[i] = *value
	}
	*v = decoded
	return nil
}

// SupportsGrantType applies the RFC 8414 and OIDC Discovery grant type default.
func SupportsGrantType(advertised AdvertisedValues, grant string) bool {
	if advertised == nil {
		return grant == "authorization_code" || grant == "implicit"
	}
	return slices.Contains(advertised, grant)
}

// SupportsResponseMode applies the RFC 8414 and OIDC Discovery response mode default.
func SupportsResponseMode(advertised AdvertisedValues, mode string) bool {
	if advertised == nil {
		return mode == "query" || mode == "fragment"
	}
	return slices.Contains(advertised, mode)
}

// SupportsClientAuthMethod applies the RFC 8414 default for token and revocation
// endpoint authentication, as also defined for the token endpoint in OIDC Discovery.
func SupportsClientAuthMethod(advertised AdvertisedValues, method string) bool {
	if advertised == nil {
		return method == "client_secret_basic"
	}
	return slices.Contains(advertised, method)
}

// DiscoveryDocument constrains the pointer to a role-specific document that embeds IssuerMetadata.
type DiscoveryDocument[T any] interface {
	*T
	discoveryIssuer() string
}

// Discover decodes RFC 8414 metadata, falling back to OIDC Discovery when the
// metadata route returns 404 or 405. It returns fresh metadata after checking
// exact issuer equality, and returns the zero value on failure. Pass the original
// issuer identifier and its non-nil ParseIssuer result to preserve its spelling.
func Discover[T any, P DiscoveryDocument[T]](ctx context.Context, client *http.Client, issuer string, u *url.URL) (T, error) {
	var zero T
	oauthMetadata := u.Scheme + "://" + u.Host + "/.well-known/oauth-authorization-server" + strings.TrimSuffix(u.EscapedPath(), "/")
	for _, endpoint := range []string{oauthMetadata, strings.TrimSuffix(issuer, "/") + "/.well-known/openid-configuration"} {
		if err := ctx.Err(); err != nil {
			return zero, err
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
		if err != nil {
			return zero, errors.New("invalid OAuth issuer")
		}
		document, status, err := Document(client, req)
		if ctxErr := ctx.Err(); ctxErr != nil {
			return zero, ctxErr
		}
		if status == http.StatusNotFound || status == http.StatusMethodNotAllowed {
			continue
		}
		if err != nil {
			return zero, err
		}
		var metadata T
		if json.Unmarshal(document, &metadata) != nil || P(&metadata).discoveryIssuer() != issuer {
			return zero, errors.New("invalid OAuth issuer metadata")
		}
		return metadata, nil
	}
	return zero, ErrUnavailable
}
