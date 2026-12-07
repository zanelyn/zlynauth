package oidc

import (
	"encoding/json/v2"

	"github.com/zanelyn/zlynauth/internal/jwks"
)

// MatchesLogoutHint checks the registration of an ID token recovered from the
// application's trusted session. The callback previously verified its signature.
func (p *Provider) MatchesLogoutHint(raw string) bool {
	data, err := jwks.LogoutHintPayload(raw)
	var claims profileClaims
	return err == nil && json.Unmarshal(data, &claims) == nil && p.registrationMatches(claims)
}
