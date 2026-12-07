package native_test

import (
	"testing"

	"github.com/zanelyn/zlynauth/native"
)

func TestRegisteredCallbackPath(t *testing.T) {
	for _, paths := range []struct {
		valid  bool
		values []string
	}{
		{true, []string{"", "/", "/callback", "/app/call%62ack/", "/app//return", "/%252f/%252e", "/a%3Fb%23c", "/%C3%A9"}},
		{false, []string{"relative", "https://other.example/cb", "//other.example/cb", "/cb?", "/cb#",
			"/%", "/%XZ", "/.", "/a/../b", "/%2e", "/.%2E/", "/%2f", "/a%2Fb", "/%5c", "/a\\b", "/white space",
			"/%20", "/%09", "/%00", "/%7F", "/%C2%85", "/%E2%80%83", "/\u00e9", "/[x]"}},
	} {
		for _, path := range paths.values {
			t.Run(path, func(t *testing.T) {
				_, err := native.New(native.Config{Issuer: deviceIssuer, ClientID: "client", Resource: deviceResource, CallbackPath: path})
				if (err == nil) != paths.valid {
					t.Fatalf("callback path %q returned %v", path, err)
				}
			})
		}
	}
}

func TestRegistrationClientIDAndResource(t *testing.T) {
	for _, tc := range []struct {
		id, resource string
		valid        bool
	}{
		{" ", "urn:example:resource", true}, {" printable~ ", "https://api.example/books?tenant=a", true},
		{"valid", "http://example.test/catalog", true}, {"", deviceResource, false}, {"a\tb", deviceResource, false},
		{"client\x7f", deviceResource, false}, {"\u00e9", deviceResource, false}, {"valid", "/relative", false},
		{"valid", "urn:example:resource#", false}, {"valid", "https://api.example/%zz", false},
		{"valid", "https://[::1]:8443/catalog?filter%5B%5D=a", true},
		{"valid", "https://[::1]:8443/catalog?filter[]=a", false},
	} {
		_, err := native.New(native.Config{Issuer: deviceIssuer, ClientID: tc.id, Resource: tc.resource})
		if (err == nil) != tc.valid {
			t.Errorf("New(%q, %q) returned %v", tc.id, tc.resource, err)
		}
	}
}
