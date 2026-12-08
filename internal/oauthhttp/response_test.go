package oauthhttp_test

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/zanelyn/zlynauth/internal/oauthhttp"
)

func TestGrantErrorDetails(t *testing.T) {
	for _, tc := range []struct {
		name, field string
		value       any
		valid       bool
	}{
		{"printable description", "error_description", " !#[ ]~", true},
		{"empty description", "error_description", "", false},
		{"control", "error_description", "first\nsecond", false},
		{"quote", "error_description", `"quoted"`, false},
		{"backslash", "error_description", `a\b`, false},
		{"Unicode", "error_description", "caf\u00e9", false},
		{"null description", "error_description", nil, false},
		{"absolute URI", "error_uri", "https://[::1]/help?error=1#info", true},
		{"relative reference", "error_uri", "../help?q=a%20b#detail", true},
		{"opaque URI", "error_uri", "urn:errors:oauth", true},
		{"fragment reference", "error_uri", "#help", true},
		{"raw space", "error_uri", "/bad path", false},
		{"Unicode URI", "error_uri", "/caf\u00e9", false},
		{"bad escape", "error_uri", "/help?code=%xz", false},
		{"bad scheme", "error_uri", "1:thing", false},
		{"invalid IP literal", "error_uri", "https://[:::]/", false},
		{"raw bracket in path", "error_uri", "/bad[1]", false},
		{"two fragments", "error_uri", "/help#a#b", false},
		{"backslash in URI", "error_uri", `a\b`, false},
		{"null URI", "error_uri", nil, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			body, err := json.Marshal(map[string]any{"error": "invalid_grant", tc.field: tc.value})
			if err != nil {
				t.Fatal(err)
			}
			got := oauthhttp.GrantErrorCode(http.StatusBadRequest, body)
			if (got == "invalid_grant") != tc.valid {
				t.Errorf("GrantErrorCode = %q, valid = %t", got, tc.valid)
			}
		})
	}
}

func TestJSONSuccessResponseMediaTypes(t *testing.T) {
	const payload = `{"value":"valid JSON"}`
	const keySetType = "application/jwk-set+json"

	endpoints := []struct {
		name string
		read func(*http.Client, *http.Request) ([]byte, int, error)
	}{
		{"metadata", func(c *http.Client, req *http.Request) ([]byte, int, error) {
			return oauthhttp.Document(c, req)
		}},
		{"keys", func(c *http.Client, req *http.Request) ([]byte, int, error) {
			return oauthhttp.Document(c, req, keySetType)
		}},
		{"grant", oauthhttp.GrantResponse},
		{"introspection", func(c *http.Client, req *http.Request) ([]byte, int, error) {
			body, status, _, err := oauthhttp.IntrospectionResponse(c, req)
			return body, status, err
		}},
	}
	cases := []struct {
		name  string
		types []string
		valid bool
	}{
		{"JSON", []string{"application/json"}, true},
		{"JSON with parameters", []string{`Application/JSON; charset="utf-8"`}, true},
		{"JWKS", []string{keySetType}, false},
		{"missing", nil, false},
		{"empty", []string{""}, false},
		{"duplicate", []string{"application/json", "application/json"}, false},
		{"comma separated", []string{"application/json, application/json"}, false},
		{"invalid parameters", []string{"application/json; charset"}, false},
		{"unrelated JSON subtype", []string{"application/problem+json"}, false},
		{"plain text", []string{"text/plain"}, false},
	}
	for _, endpoint := range endpoints {
		for _, tc := range cases {
			t.Run(endpoint.name+"/"+tc.name, func(t *testing.T) {
				client := oauthhttp.Client(&http.Client{Transport: discoveryTransport(func(req *http.Request) (*http.Response, error) {
					return &http.Response{
						StatusCode: http.StatusOK,
						Header:     http.Header{"Content-Type": tc.types},
						Body:       io.NopCloser(strings.NewReader(payload)),
						Request:    req,
					}, nil
				})})
				req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, "https://issuer.example/", nil)
				if err != nil {
					t.Fatal(err)
				}
				body, status, err := endpoint.read(client, req)
				if status != http.StatusOK {
					t.Fatalf("status = %d, want 200", status)
				}
				if tc.valid || endpoint.name == "keys" && tc.name == "JWKS" {
					if err != nil || string(body) != payload {
						t.Fatalf("response body = %q, error = %v", body, err)
					}
				} else if body != nil || !errors.Is(err, oauthhttp.ErrInvalidDocument) {
					t.Fatalf("response body = %q, error = %v, want invalid document", body, err)
				}
			})
		}
	}
}
