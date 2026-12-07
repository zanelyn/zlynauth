package oauthhttp

import "regexp"

var bearerToken = regexp.MustCompile(`^[A-Za-z0-9._~+/-]+=*$`)

// ValidBearerToken reports whether a credential matches RFC 6750 section 2.1's b64token.
func ValidBearerToken(token string) bool {
	return bearerToken.MatchString(token)
}
