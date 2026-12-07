package resource

import (
	"errors"
	"net/url"
	"slices"
	"strings"

	"github.com/zanelyn/zlynauth/internal/oauthhttp"
)

// Metadata describes a header-authenticated protected resource under RFC 9728.
// Publish its JSON encoding at Location using the application/json media type.
type Metadata struct {
	Resource               string   `json:"resource"`
	AuthorizationServers   []string `json:"authorization_servers,omitempty"`
	ScopesSupported        []string `json:"scopes_supported,omitempty"`
	BearerMethodsSupported []string `json:"bearer_methods_supported"`
	Location               *url.URL `json:"-"`
}

// NewMetadata builds a document for the exact public HTTPS resource identifier,
// which may differ from the verifier's audience. An empty issuer or scope list
// omits the corresponding optional metadata. No network requests are made.
func NewMetadata(resourceURI, issuer string, scopes ...string) (Metadata, error) {
	location, err := httpsURI(resourceURI)
	if err != nil {
		return Metadata{}, err
	}
	var servers []string
	if issuer != "" {
		if _, err := httpsURI(issuer); err != nil || strings.Contains(issuer, "?") {
			return Metadata{}, errors.New("invalid authorization server identifier")
		}
		servers = []string{issuer}
	}
	if !oauthhttp.ValidScopes(scopes) {
		return Metadata{}, errors.New("invalid supported scope")
	}
	const prefix = "/.well-known/oauth-protected-resource"
	escaped := location.EscapedPath()
	if escaped == "/" {
		location.Path, escaped = "", ""
	}
	location.Path, location.RawPath = prefix+location.Path, prefix+escaped
	return Metadata{Resource: resourceURI, AuthorizationServers: servers, ScopesSupported: slices.Clone(scopes),
		BearerMethodsSupported: []string{"header"}, Location: location}, nil
}

func httpsURI(raw string) (*url.URL, error) {
	if u := oauthhttp.ParseHTTPSURL(raw); u != nil && oauthhttp.ValidResourceURI(raw) {
		return u, nil
	}
	return nil, errors.New("invalid HTTPS URI")
}
