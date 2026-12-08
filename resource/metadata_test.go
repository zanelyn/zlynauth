package resource_test

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/zanelyn/zlynauth/resource"
)

func TestMetadataPublication(t *testing.T) {
	t.Parallel()
	const origin = "https://[::1]:8443"
	const prefix = origin + "/.well-known/oauth-protected-resource"
	const issuer = "https://issuer.example/tenant"
	for _, tc := range []struct{ suffix, location string }{
		{"", prefix},
		{"/", prefix},
		{"/?tenant=one", prefix + "?tenant=one"},
		{"/catalog?filter%5B%5D=a", prefix + "/catalog?filter%5B%5D=a"},
		{"/tenant/catalog/", prefix + "/tenant/catalog/"},
		{"/tenant%2fwest/%22?category=a%26b", prefix + "/tenant%2fwest/%22?category=a%26b"},
	} {
		uri := origin + tc.suffix
		meta, err := resource.NewMetadata(uri, issuer, "catalog:read")
		if err != nil {
			t.Fatal(err)
		}
		doc, err := json.Marshal(meta)
		if err != nil {
			t.Fatal(err)
		}
		want := `{"resource":"` + uri + `","authorization_servers":["` + issuer + `"],"scopes_supported":["catalog:read"],"bearer_methods_supported":["header"]}`
		if string(doc) != want || meta.Location.String() != tc.location {
			t.Fatalf("location %q, document %s", meta.Location, doc)
		}
	}
	meta, err := resource.NewMetadata("https://api.example:8443", "")
	if err != nil {
		t.Fatal(err)
	}
	doc, err := json.Marshal(meta)
	if err != nil || string(doc) != `{"resource":"https://api.example:8443","bearer_methods_supported":["header"]}` {
		t.Fatalf("minimal metadata = %s, %v", doc, err)
	}
}

func TestBearerChallenge(t *testing.T) {
	t.Parallel()
	const meta = "https://api.example/.well-known/oauth-protected-resource/a%22b?x=%5C"
	for _, tc := range []struct {
		url, code string
		scopes    []string
		want      string
	}{
		{meta, "", nil, `Bearer resource_metadata="` + meta + `"`},
		{"", "", []string{"books:read"}, `Bearer scope="books:read"`},
		{"", resource.ErrorInvalidRequest, nil, `Bearer error="invalid_request"`},
		{"", resource.ErrorInvalidToken, nil, `Bearer error="invalid_token"`},
		{meta, resource.ErrorInsufficientScope, []string{"books:read", "books:write"}, `Bearer error="insufficient_scope", resource_metadata="` + meta + `", scope="books:read books:write"`},
	} {
		got, err := resource.BearerChallenge(tc.url, tc.code, tc.scopes...)
		if err != nil || got != tc.want {
			t.Errorf("challenge = %q, %v", got, err)
		}
	}
}

func TestInvalidMetadataAndChallenges(t *testing.T) {
	t.Parallel()
	for _, input := range []string{"relative", "http://example.com", "https://user:private@example.com",
		"https://example.com/#", "https://example.com/?x=\"private", "https://example.com/\\private",
		"https://example.com/path with space", "https://example.com/?bad=%", "https://example.com/\r\nprivate",
		"https://[::1]:8443/catalog?filter[]=a"} {
		if _, err := resource.NewMetadata(input, ""); err == nil {
			t.Errorf("accepted resource URI %q", input)
		}
		if value, err := resource.BearerChallenge(input, ""); value != "" || err == nil || strings.Contains(err.Error(), "private") {
			t.Errorf("unsafe metadata challenge for %q", input)
		}
	}
	for _, scope := range []string{"", "two words", "line\nfeed", "quote\"", "back\\slash", "é"} {
		if _, err := resource.NewMetadata("https://api.example", "", scope); err == nil {
			t.Errorf("accepted supported scope %q", scope)
		}
		if value, err := resource.BearerChallenge("", "", scope); value != "" || err == nil {
			t.Errorf("accepted required scope %q", scope)
		}
	}
	if _, err := resource.NewMetadata("https://api.example", "https://issuer.example?tenant=one"); err == nil {
		t.Fatal("accepted query in issuer identifier")
	}
	if got, err := resource.BearerChallenge("", "unrecognized"); got != "" || err == nil {
		t.Fatal("accepted arbitrary Bearer error")
	}
	if got, err := resource.BearerChallenge("", ""); got != "" || err == nil {
		t.Fatal("accepted Bearer challenge without parameters")
	}
}
