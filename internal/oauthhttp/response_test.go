package oauthhttp_test

import (
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/zanelyn/zlynauth/internal/oauthhttp"
)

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
