package oauthhttp_test

import (
	"encoding/json"
	"net/http"
	"net/url"
	"testing"

	"github.com/zanelyn/zlynauth/internal/oauthhttp"
)

func TestHTTPSURLSyntax(t *testing.T) {
	for _, tc := range []struct {
		name string
		path string
		want bool
	}{
		{"escaped spaces and percent", "/a%20b?fixed=a%20b%25", true},
		{"escaped question mark", "/a%3fb", true},
		{"path punctuation", "/a!$&'()*+,-.;=:@~_/", true},
		{"query punctuation", "?q=/p?x=:@!$'()*+,-._~", true},
		{"escaped brackets and Unicode", "/%5b%C3%A9%5D?q=%5b%5D", true},
		{"bare path brackets", "/path[0]", false},
		{"bare query brackets", "?items[]=one", false},
		{"bare path quote", "/path\"name", false},
		{"bare query quote", "?q=\"name\"", false},
		{"bare path angle bracket", "/<path>", false},
		{"bare query angle bracket", "?q=<value>", false},
		{"bare path brace", "/{path}", false},
		{"bare query pipe", "?q=a|b", false},
		{"bare path Unicode", "/café", false},
		{"bare query Unicode", "?q=café", false},
		{"bare path space", "/a b", false},
		{"bare query space", "/a?fixed=a b", false},
		{"Unicode whitespace", "/a?fixed=a\u00a0b", false},
		{"ASCII control", "/a?fixed=a\x7fb", false},
		{"Unicode control", "/a?fixed=a\u0085b", false},
		{"bare query percent", "/a?fixed=%", false},
		{"malformed query key escape", "/a?%G0=a", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			raw := "https://issuer.example" + tc.path
			if got := oauthhttp.HTTPSURL(raw); got != tc.want {
				t.Errorf("HTTPSURL(%q) = %t, want %t", raw, got, tc.want)
			}
			if got := oauthhttp.ValidEndpointURL(raw, "state"); got != tc.want {
				t.Errorf("ValidEndpointURL(%q) = %t, want %t", raw, got, tc.want)
			}
		})
	}
}

func TestHTTPSURLPreservesEscapedPathAndQuery(t *testing.T) {
	const path = "/%6A%2f%3F/%5b"
	const query = "x=%2f%2F&y=%7e"
	u := oauthhttp.ParseHTTPSURL("HTTPS://[2001:db8::1]:8443" + path + "?" + query)
	if u == nil || u.Hostname() != "2001:db8::1" || u.EscapedPath() != path || u.RawQuery != query {
		t.Fatal("IPv6 endpoint lost its original path or query spelling")
	}
}

func TestHTTPSURLPorts(t *testing.T) {
	for _, tc := range []struct {
		host, hostname, port string
	}{
		{"issuer.example", "issuer.example", ""},
		{"issuer.example:1", "issuer.example", "1"},
		{"issuer.example:00443", "issuer.example", "00443"},
		{"issuer.example:65535", "issuer.example", "65535"},
		{"[::1]", "::1", ""},
		{"[::1]:8443", "::1", "8443"},
	} {
		u := oauthhttp.ParseHTTPSURL("https://" + tc.host + "/authorize")
		if u == nil || u.Hostname() != tc.hostname || u.Port() != tc.port {
			t.Errorf("ParseHTTPSURL with authority %q returned %v", tc.host, u)
		}
	}
	for _, host := range []string{
		"issuer.example:", "issuer.example:0", "issuer.example:000", "issuer.example:65536",
		"[::1]:", "[::1]:0", "[::1]:65536",
	} {
		if u := oauthhttp.ParseHTTPSURL("https://" + host + "/authorize"); u != nil {
			t.Errorf("ParseHTTPSURL accepted invalid authority %q", host)
		}
	}
}

func TestOAuthErrorCodeSyntax(t *testing.T) {
	for _, tc := range []struct {
		name  string
		code  string
		valid bool
	}{
		{"standard error", "invalid_grant", true},
		{"extension with spaces and punctuation", " custom!#[ ]~ ", true},
		{"space", " ", true},
		{"empty", "", false},
		{"double quote", "bad\"code", false},
		{"backslash", "bad\\code", false},
		{"control", "bad\x00code", false},
		{"newline", "bad\ncode", false},
		{"DEL", "bad\x7fcode", false},
		{"non-ASCII", "bad\u00e9code", false},
		{"invalid UTF-8", "bad\xffcode", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			params := url.Values{"error": {tc.code}}
			if got := oauthhttp.ValidAuthorizationResult(params); got != tc.valid {
				t.Errorf("authorization result validity = %t, want %t", got, tc.valid)
			}

			body, err := json.Marshal(map[string]string{"error": tc.code})
			if err != nil {
				t.Fatal(err)
			}
			var want string
			if tc.valid {
				want = tc.code
			}
			if got := oauthhttp.GrantErrorCode(http.StatusBadRequest, body); got != want {
				t.Errorf("grant error code = %q, want %q", got, want)
			}
		})
	}
}

func TestAuthorizationResultCodeSyntax(t *testing.T) {
	for _, tc := range []struct {
		name string
		code string
		want bool
	}{
		{"printable ASCII boundaries", " 0~", true},
		{"opaque punctuation", "code!%&+=/?", true},
		{"empty", "", false},
		{"NUL", "co\x00de", false},
		{"line break", "co\nde", false},
		{"DEL", "co\x7fde", false},
		{"Unicode", "co\u00e9de", false},
		{"invalid UTF-8", "co\xffde", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := oauthhttp.ValidAuthorizationResult(url.Values{"code": {tc.code}}); got != tc.want {
				t.Errorf("authorization result validity = %t, want %t", got, tc.want)
			}
		})
	}
}
