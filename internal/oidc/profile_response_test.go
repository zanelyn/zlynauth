package oidc_test

import (
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/zanelyn/zlynauth"
	"github.com/zanelyn/zlynauth/internal/oauthhttp"
	"github.com/zanelyn/zlynauth/internal/oidc"
)

type providerRoundTrip func(*http.Request) (*http.Response, error)

func (f providerRoundTrip) RoundTrip(req *http.Request) (*http.Response, error) { return f(req) }

type countedUserInfoBody struct {
	reader                   io.Reader
	closeErr                 error
	reads, bytesRead, closes int
}

func (b *countedUserInfoBody) Read(p []byte) (int, error) {
	b.reads++
	n, err := b.reader.Read(p)
	b.bytesRead += n
	return n, err
}

func (b *countedUserInfoBody) Close() error {
	b.closes++
	return b.closeErr
}

func TestUserInfoResponseHeadersBeforeBody(t *testing.T) {
	t.Parallel()
	cfg := testProvider(t, nil, nil)
	const validProfile = `{"sub":"stable-id","name":"updated"}`
	for _, tc := range []struct {
		name                               string
		status                             int
		contentTypes                       []string
		algorithm                          zlynauth.SigningAlgorithm
		read, merge, oversized, closeFails bool
	}{
		{name: "failed status", status: http.StatusUnauthorized, contentTypes: []string{"application/json"}},
		{name: "missing type", status: http.StatusOK},
		{name: "ambiguous type", status: http.StatusOK, contentTypes: []string{"application/json", "application/json"}},
		{name: "combined types", status: http.StatusOK, contentTypes: []string{"application/json, application/json"}},
		{name: "malformed type", status: http.StatusOK, contentTypes: []string{"application/json; charset"}},
		{name: "JWT for JSON", status: http.StatusOK, contentTypes: []string{"application/jwt"}},
		{name: "JSON for JWT", status: http.StatusOK, contentTypes: []string{"application/json"}, algorithm: zlynauth.RS256},
		{name: "matching type", status: http.StatusOK, contentTypes: []string{"application/json; charset=UTF-8"}, read: true, merge: true},
		{name: "over response limit", status: http.StatusOK, contentTypes: []string{"application/json"}, read: true, oversized: true},
		{name: "close error", status: http.StatusOK, contentTypes: []string{"application/json"}, read: true, closeFails: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			content := validProfile
			if tc.oversized {
				content += strings.Repeat(" ", oauthhttp.MaxResponseBytes)
			}
			body := &countedUserInfoBody{reader: strings.NewReader(content)}
			if tc.closeFails {
				body.closeErr = errors.New("test close error")
			}
			config := cfg
			config.UserInfoSigningAlgorithm = tc.algorithm
			config.HTTPClient = &http.Client{Transport: providerRoundTrip(func(req *http.Request) (*http.Response, error) {
				if req.URL.Path != "/profile" {
					return cfg.HTTPClient.Transport.RoundTrip(req)
				}
				return &http.Response{StatusCode: tc.status, Header: http.Header{"Content-Type": tc.contentTypes}, Body: body}, nil
			})}
			p, err := oidc.New(t.Context(), config)
			if err != nil {
				t.Fatal(err)
			}
			id, err := p.Exchange(t.Context(), "valid", "verifier", "nonce")
			wantName := "signed"
			if tc.merge {
				wantName = "updated"
			}
			if err != nil || id.Name != wantName {
				t.Errorf("exchange returned name %q, error %v", id.Name, err)
			}
			if (body.reads > 0) != tc.read || body.closes != 1 {
				t.Errorf("UserInfo body had %d reads and %d closes, want read %t and one close", body.reads, body.closes, tc.read)
			}
			if tc.oversized && body.bytesRead != oauthhttp.MaxResponseBytes+1 {
				t.Errorf("UserInfo read %d bytes, want limit plus one byte", body.bytesRead)
			}
		})
	}
}
