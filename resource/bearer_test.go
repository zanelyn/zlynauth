package resource_test

import (
	"encoding/json"
	"errors"
	"fmt"
	"testing"

	"github.com/zanelyn/zlynauth/resource"
)

func TestParseBearerHeader(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name   string
		values []string
		token  string
		err    error
	}{
		{"absent", nil, "", nil},
		{"empty field", []string{""}, "", resource.ErrMalformedAuthorization},
		{"unsupported scheme", []string{"Basic"}, "", resource.ErrUnsupportedAuthScheme},
		{"unsupported credentials", []string{"Basic Zm9vOmJhcg=="}, "", resource.ErrUnsupportedAuthScheme},
		{"unsupported scheme with parameters", []string{`Digest realm="app", nonce="n"`}, "", resource.ErrUnsupportedAuthScheme},
		{"invalid scheme", []string{"Bas/ic token"}, "", resource.ErrMalformedAuthorization},
		{"missing token", []string{"Bearer"}, "", resource.ErrMalformedAuthorization},
		{"empty token", []string{"Bearer   "}, "", resource.ErrMalformedAuthorization},
		{"tab separator", []string{"Bearer\tvalue"}, "", resource.ErrMalformedAuthorization},
		{"embedded space", []string{"Bearer two tokens"}, "", resource.ErrMalformedAuthorization},
		{"misplaced padding", []string{"Bearer a=b"}, "", resource.ErrMalformedAuthorization},
		{"comma-separated bearers", []string{"Bearer first, Bearer second"}, "", resource.ErrMalformedAuthorization},
		{"repeated fields", []string{"Bearer first", "Basic second"}, "", resource.ErrMalformedAuthorization},
		{"bearer", []string{"bEaReR   Ab09._~+/-=="}, "Ab09._~+/-==", nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			token, err := resource.ParseBearerHeader(tc.values)
			if token.Value() != tc.token || token.IsZero() != (tc.token == "") || !errors.Is(err, tc.err) {
				t.Errorf("unexpected token or error, want error %v", tc.err)
			}
		})
	}
}

func TestParsedBearerRedaction(t *testing.T) {
	token, err := resource.ParseBearerHeader([]string{"Bearer private-credential"})
	if err != nil {
		t.Fatal(err)
	}
	encoded, err := json.Marshal(token)
	if err != nil || string(encoded) != `"[REDACTED]"` || fmt.Sprint(token) != "[REDACTED]" {
		t.Fatal("parsed credential was not redacted")
	}
}
