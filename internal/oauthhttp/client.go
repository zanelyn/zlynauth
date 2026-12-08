// Package oauthhttp implements shared OAuth wire rules and bounded HTTPS requests to configured issuers.
package oauthhttp

import (
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
	"unicode"
)

// HTTPSURL reports whether raw names a trusted channel without userinfo or a fragment.
func HTTPSURL(raw string) bool {
	return ParseHTTPSURL(raw) != nil
}

// ParseHTTPSURL returns the parsed HTTPS URL, or nil for an invalid endpoint.
// The original path and query must use RFC 3986 characters or percent-encoded octets.
func ParseHTTPSURL(raw string) *url.URL {
	if strings.ContainsAny(raw, "#\\") || strings.ContainsFunc(raw, unicode.IsSpace) || strings.ContainsFunc(raw, unicode.IsControl) {
		return nil
	}
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || strings.HasSuffix(u.Host, ":") {
		return nil
	}
	if port := u.Port(); port != "" {
		if number, err := strconv.ParseUint(port, 10, 16); err != nil || number == 0 {
			return nil
		}
	}
	// EscapedPath can silently escape invalid raw characters. Inspect the input
	// after the authority so IPv6 brackets are handled by the host parser.
	authorityAndRest := raw[len("https://"):]
	if i := strings.IndexAny(authorityAndRest, "/?"); i >= 0 && !uriPathQuery.MatchString(authorityAndRest[i:]) {
		return nil
	}
	return u
}

// ParseIssuer returns a trusted HTTPS issuer URL, or nil for an invalid identifier.
func ParseIssuer(raw string) *url.URL {
	if strings.Contains(raw, "?") {
		return nil
	}
	return ParseHTTPSURL(raw)
}

// MaxResponseBytes bounds each issuer response, including the token response carrying an ID token.
const MaxResponseBytes = 1 << 20

type boundedTransport struct {
	next http.RoundTripper
}

func (t boundedTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	resp, err := t.next.RoundTrip(req)
	if err == nil && resp.Body != nil {
		resp.Body = http.MaxBytesReader(nil, resp.Body, MaxResponseBytes)
	}
	return resp, err
}

// Client copies the supplied transport and timeout. It refuses redirects, drops any
// cookie jar, and limits every response body to 1 MiB.
func Client(configured *http.Client) *http.Client {
	client := &http.Client{
		Timeout: 10 * time.Second,
		// A 307/308 could forward the code, verifier, and client secret.
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	transport := http.DefaultTransport
	if configured != nil {
		if configured.Transport != nil {
			transport = configured.Transport
		}
		if configured.Timeout > 0 {
			client.Timeout = configured.Timeout
		}
	}
	client.Transport = boundedTransport{next: transport}
	return client
}
