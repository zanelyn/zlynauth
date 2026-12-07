package resource

import (
	"errors"
	"strings"

	"github.com/zanelyn/zlynauth/internal/oauthhttp"
)

// BearerChallenge builds the WWW-Authenticate header value for RFC 6750 and
// RFC 9728. Use an empty code for missing credentials, invalid_request for a
// malformed request, invalid_token for a rejected token, or insufficient_scope
// for a missing grant. Supply at least one of metadataURL, code, or a required scope.
func BearerChallenge(metadataURL, code string, requiredScopes ...string) (string, error) {
	var params []string
	switch code {
	case "":
	case "invalid_request", "invalid_token", "insufficient_scope":
		params = append(params, `error="`+code+`"`)
	default:
		return "", errors.New("invalid Bearer challenge error code")
	}
	if metadataURL != "" {
		if _, err := httpsURI(metadataURL); err != nil {
			return "", err
		}
		params = append(params, `resource_metadata="`+metadataURL+`"`)
	}
	if len(requiredScopes) > 0 {
		if !oauthhttp.ValidScopes(requiredScopes) {
			return "", errors.New("invalid required scope")
		}
		params = append(params, `scope="`+strings.Join(requiredScopes, " ")+`"`)
	}
	if len(params) == 0 {
		return "", errors.New("missing Bearer challenge parameters")
	}
	return "Bearer " + strings.Join(params, ", "), nil
}
