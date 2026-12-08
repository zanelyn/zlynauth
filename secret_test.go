package zlynauth_test

import (
	"testing"

	"github.com/zanelyn/zlynauth"
)

func TestSecretIsZero(t *testing.T) {
	var zero zlynauth.Secret
	if !zero.IsZero() || !zlynauth.NewSecret("").IsZero() {
		t.Fatal("empty secret reported as present")
	}
	if zlynauth.NewSecret(" ").IsZero() {
		t.Fatal("nonempty secret reported as empty")
	}
}
