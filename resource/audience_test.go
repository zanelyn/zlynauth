package resource

import (
	"errors"
	"slices"
	"testing"
)

func TestIntrospectionAudienceForms(t *testing.T) {
	for _, tc := range []struct {
		wire string
		want []string
		bad  bool
	}{
		{`"catalog"`, []string{"catalog"}, false},
		{`["catalog","other"]`, []string{"catalog", "other"}, false},
		{`[]`, nil, false},
		{`["catalog",null]`, nil, true},
		{`{"catalog":true}`, nil, true},
		{`null`, nil, true},
	} {
		t.Run(tc.wire, func(t *testing.T) {
			claims, err := decodeIntrospection([]byte(`{"active":true,"aud":`+tc.wire+`}`), "https://issuer.example")
			if tc.bad {
				if !errors.Is(err, ErrUnavailable) {
					t.Fatalf("malformed introspection audience: %v", err)
				}
			} else if err != nil || !slices.Equal(claims.Audience, tc.want) {
				t.Fatalf("audience = %q, %v", claims.Audience, err)
			}
		})
	}
}
