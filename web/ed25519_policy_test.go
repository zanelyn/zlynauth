package web_test

import (
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"reflect"
	"testing"

	"github.com/zanelyn/zlynauth"
	"github.com/zanelyn/zlynauth/web"
)

func TestEd25519RegistrationAndDiscovery(t *testing.T) {
	t.Parallel()
	const (
		idAlgorithms   = "id_token_signing_alg_values_supported"
		infoAlgorithms = "userinfo_signing_alg_values_supported"
	)
	for _, tc := range []struct {
		name        string
		id, info    zlynauth.SigningAlgorithm
		advertised  map[string][]string
		wantSuccess bool
		offline     bool
	}{
		{"explicit Ed25519", zlynauth.Ed25519, zlynauth.Ed25519, nil, true, false},
		{"legacy ID registration", "EdDSA", zlynauth.Ed25519, nil, false, true},
		{"legacy UserInfo registration", zlynauth.Ed25519, "EdDSA", nil, false, true},
		{"legacy ID metadata", zlynauth.Ed25519, zlynauth.Ed25519, map[string][]string{idAlgorithms: {"EdDSA"}}, false, false},
		{"legacy UserInfo metadata", zlynauth.Ed25519, zlynauth.Ed25519, map[string][]string{infoAlgorithms: {"EdDSA"}}, false, false},
		{"both identifiers advertised", zlynauth.Ed25519, zlynauth.Ed25519, map[string][]string{idAlgorithms: {"EdDSA", "Ed25519"}, infoAlgorithms: {"EdDSA", "Ed25519"}}, true, false},
		{"default with only Ed25519", "", "", nil, false, false},
		{"default with RS256 advertised", "", "", map[string][]string{idAlgorithms: {"Ed25519", "RS256"}}, true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			issuer := &callbackIssuer{t: t, alg: zlynauth.Ed25519, advertised: tc.advertised, offline: tc.offline}
			cfg := issuer.config()
			cfg.IDTokenSigningAlgorithm, cfg.UserInfoSigningAlgorithm = tc.id, tc.info
			client, err := web.New(t.Context(), cfg)
			if tc.wantSuccess && (err != nil || client == nil) || !tc.wantSuccess && (err == nil || client != nil) {
				t.Fatalf("want successful discovery %v, got %v", tc.wantSuccess, err)
			}
		})
	}
}

func TestCallbackRejectsLegacyEdDSASignatures(t *testing.T) {
	t.Parallel()
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	issuer := &callbackIssuer{t: t, alg: zlynauth.Ed25519, key: key, signAs: map[string]zlynauth.SigningAlgorithm{"ID token": "EdDSA"}}
	client := issuer.client()
	if got, err := issuer.signInWith(t.Context(), client); !errors.Is(err, web.ErrInvalidCallback) || !reflect.ValueOf(got).IsZero() {
		t.Fatalf("legacy ID token returned %v", err)
	}
	issuer.signAs = map[string]zlynauth.SigningAlgorithm{"UserInfo": "EdDSA"}
	if got, err := issuer.signInWith(t.Context(), client); err != nil || got.Identity.Subject != "test-person" || got.Identity.Name != "ID token" {
		t.Fatalf("legacy UserInfo returned identity %q, error %v", got.Identity.Name, err)
	}
}
