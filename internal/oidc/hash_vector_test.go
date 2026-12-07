// Test values come from Section 3 and Table 2 of the OpenID Foundation's
// Token Hash Algorithm Implementer's Guide, draft 00. See THIRD_PARTY_NOTICES.md.

package oidc

import (
	"testing"

	"github.com/zanelyn/zlynauth"
)

func TestEd25519AccessTokenHash(t *testing.T) {
	const token = "YmJiZTAwYmYtMzgyOC00NzhkLTkyOTItNjJjNDM3MGYzOWIy9sFhvH8K_x8UIHj1osisS57f5DduL" // #nosec G101 -- Public example from Table 2.
	const hash = "p2LHG4H-8pYDc0hyVOo3iIHvZJUqe9tbj3jESOuXbkY"
	if !matchesAccessTokenHash(zlynauth.Ed25519, token, hash) ||
		matchesAccessTokenHash(zlynauth.Ed25519, token+"A", hash) {
		t.Fatal("Ed25519 access token hash differs from published vector")
	}
}
