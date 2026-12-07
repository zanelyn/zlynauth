package oauthhttp_test

import (
	"testing"

	"github.com/zanelyn/zlynauth/internal/oauthhttp"
)

func TestResourceIdentifierURI(t *testing.T) {
	for _, raw := range []string{
		"urn:example:catalog", "URN:example:a%2Fb", "api://catalog/v1",
		"https://[::1]:8443/a%20b?scope=a%23b", "urn:example:catalog?tenant=one",
		"example://r%65source/doc", "example://[v1.host]/path", "dav:",
	} {
		if !oauthhttp.ValidResourceURI(raw) {
			t.Errorf("rejected absolute resource identifier %q", raw)
		}
	}
	for _, raw := range []string{
		"", "/catalog", "//catalog", "1urn:catalog", "urn:ex ample", "urn:example:a\n",
		"urn:example:a\u00a0b", "urn:example:catalog#", "urn:example:catalog#part",
		"urn:example:%", "urn:example:%XZ", "https://example/?bad=%", "https://[::1",
		"urn:example:a\\b", "urn:example:<catalog>", "example://[bad]/path",
		"example://a@b@c/path", "example://host:abc/path", "urn:test:query?raw=[]",
	} {
		if oauthhttp.ValidResourceURI(raw) {
			t.Errorf("accepted invalid resource identifier %q", raw)
		}
	}
}
