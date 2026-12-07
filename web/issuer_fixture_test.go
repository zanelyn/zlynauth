package web_test

import (
	"crypto"
	"encoding/json"
	"net/http"
	"testing"

	"github.com/zanelyn/zlynauth"
	"github.com/zanelyn/zlynauth/internal/josetest"
)

func fixtureKeys(t *testing.T, key crypto.Signer, kid string, alg zlynauth.SigningAlgorithm, extra ...josetest.Key) http.HandlerFunc {
	t.Helper()
	set := josetest.KeySet{Keys: []josetest.Key{{Key: key.Public(), KeyID: kid, Algorithm: string(alg), Use: "sig"}}}
	set.Keys = append(set.Keys, extra...)
	return func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if err := json.NewEncoder(w).Encode(set); err != nil {
			t.Error(err)
		}
	}
}

func signFixture(t *testing.T, key crypto.Signer, kid string, alg zlynauth.SigningAlgorithm, claims string) string {
	t.Helper()
	header := map[string]any{}
	if kid != "" {
		header["kid"] = kid
	}
	return josetest.Sign(t, string(alg), key, header, []byte(claims))
}
