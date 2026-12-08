package resource

import (
	"errors"
	"regexp"
	"strings"

	"github.com/zanelyn/zlynauth"
	"github.com/zanelyn/zlynauth/internal/oauthhttp"
)

// ErrUnsupportedAuthScheme indicates that an explicit Authorization header
// selected a scheme other than Bearer.
var ErrUnsupportedAuthScheme = errors.New("unsupported authorization scheme")

// ErrMalformedAuthorization indicates a malformed or repeated Authorization header.
var ErrMalformedAuthorization = errors.New("malformed Authorization header")

// HTTP authentication schemes are ASCII tokens (RFC 9110 sections 5.6.2 and 11.1).
var authScheme = regexp.MustCompile("^[A-Za-z0-9!#$%&'*+.^_`|~-]+$")

// ParseBearerHeader extracts the credential from r.Header.Values("Authorization").
// An absent field returns a zero [zlynauth.Secret] and nil. An explicit non-Bearer
// scheme returns [ErrUnsupportedAuthScheme]. Empty or repeated fields and malformed
// Bearer credentials return [ErrMalformedAuthorization]. Every error returns a zero
// secret and omits input values. Pass the credential's Value to [Verifier.VerifyAccessToken].
func ParseBearerHeader(values []string) (zlynauth.Secret, error) {
	if len(values) == 0 {
		return zlynauth.Secret{}, nil
	}
	if len(values) != 1 {
		return zlynauth.Secret{}, ErrMalformedAuthorization
	}
	scheme, credential, _ := strings.Cut(values[0], " ")
	if !authScheme.MatchString(scheme) {
		return zlynauth.Secret{}, ErrMalformedAuthorization
	}
	if !strings.EqualFold(scheme, "Bearer") {
		return zlynauth.Secret{}, ErrUnsupportedAuthScheme
	}
	token := strings.TrimLeft(credential, " ")
	if !oauthhttp.ValidBearerToken(token) {
		return zlynauth.Secret{}, ErrMalformedAuthorization
	}
	return zlynauth.NewSecret(token), nil
}
