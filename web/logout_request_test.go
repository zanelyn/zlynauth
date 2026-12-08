package web_test

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/zanelyn/zlynauth"
	"github.com/zanelyn/zlynauth/web"
)

func TestParseLogoutReturn(t *testing.T) {
	cfg := logoutIssuer(t).config()
	cfg.PostLogoutRedirectURI = "https://rp.example/%6Fut?tenant=x&view=a&view=b"
	client, err := web.New(t.Context(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	const path = "/%6Fut?view=a&tenant=x&view=b"
	maximum := strings.Repeat("é", 512)
	for _, tc := range []struct {
		name, method, target, state string
		valid                       bool
	}{
		{"landing", "GET", path + "&extra=1", "", true},
		{"correlated", "GET", path + "&st%61te=a%2Bb", "a+b", true},
		{"byte limit", "GET", path + "&state=" + url.QueryEscape(maximum), maximum, true},
		{"over limit", "GET", path + "&state=" + url.QueryEscape(maximum+"a"), "", false},
		{"missing fixed key", "GET", "/%6Fut?view=a&view=b", "", false},
		{"wrong list order", "GET", "/%6Fut?tenant=x&view=b&view=a", "", false},
		{"extra fixed value", "GET", path + "&view=b", "", false},
		{"different escaped path", "GET", "/out?view=a&tenant=x&view=b", "", false},
		{"missing value", "GET", path + "&state", "", false},
		{"duplicate state", "GET", path + "&state=a&st%61te=a", "", false},
		{"invalid query", "GET", path + "&bad=%zz", "", false},
		{"head", "HEAD", path, "", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequestWithContext(t.Context(), tc.method, tc.target, nil)
			got, err := client.ParseLogoutReturn(req)
			if (err == nil) != tc.valid || (!tc.valid && !errors.Is(err, web.ErrInvalidLogoutReturn)) ||
				got.Value() != tc.state || got.IsZero() != (tc.state == "") {
				t.Fatal("unexpected logout return classification")
			}
			if raw, err := json.Marshal(got); err != nil || strings.Contains(string(raw), "a+b") {
				t.Fatal("returned state appeared in JSON", err)
			}
		})
	}
	cfg.PostLogoutRedirectURI = ""
	withoutReturn, err := web.New(t.Context(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	r := httptest.NewRequestWithContext(t.Context(), http.MethodGet, path, nil)
	if _, err := withoutReturn.ParseLogoutReturn(r); !errors.Is(err, web.ErrInvalidLogoutReturn) {
		t.Fatal(err)
	}
}

func TestLogoutStateRequiresFormSafeText(t *testing.T) {
	cfg := logoutIssuer(t).config()
	cfg.PostLogoutRedirectURI = "https://rp.example/logout-return"
	client, err := web.New(t.Context(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	invalid := []string{"opaque\xffvalue", "truncated\xe2\x82"}
	for ch := byte(0); ch <= 0x7f; ch++ {
		if ch < 0x20 || ch == 0x7f {
			invalid = append(invalid, "opaque"+string(ch)+"value")
		}
	}
	for _, state := range invalid {
		outgoing, err := client.PrepareLogout(web.LogoutOptions{State: zlynauth.NewSecret(state)})
		if err == nil || strings.Contains(err.Error(), state) || outgoing.RedirectURL() != "" {
			t.Fatal("prepared or exposed invalid logout state")
		}
		r := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/logout-return?state="+url.QueryEscape(state), nil)
		if got, err := client.ParseLogoutReturn(r); !errors.Is(err, web.ErrInvalidLogoutReturn) || !got.IsZero() {
			t.Fatal("accepted invalid logout return state")
		}
	}
}

func TestVerifyBackChannelLogoutRequest(t *testing.T) {
	fixture := logoutIssuer(t)
	client := fixture.client()
	token := fixture.sign(logoutClaims(time.Now()), "logout")
	const media = "application/x-www-form-urlencoded"
	body := url.Values{"logout_token": {token}, "extension": {"one", "two"}}.Encode()
	const limit = 256 << 10
	full := body + "&padding=" + strings.Repeat("x", limit-len(body)-len("&padding="))
	for _, tc := range []struct {
		name, method, body string
		headers            []string
		valid              bool
	}{
		{"form extensions", "POST", body, []string{media + "; charset=UTF-8"}, true},
		{"full budget", "POST", full, []string{media}, true},
		{"over budget", "POST", full + "x", []string{media}, false},
		{"empty", "POST", "logout_token=", []string{media}, false},
		{"query only", "POST", "extension=1", []string{media}, false},
		{"malformed form", "POST", body + "&bad=%xx", []string{media}, false},
		{"duplicate token", "POST", body + "&logout%5ftoken=" + token, []string{media}, false},
		{"token rejected", "POST", "logout_token=unsigned", []string{media}, false},
		{"wrong method", "GET", body, []string{media}, false},
		{"no type", "POST", body, nil, false},
		{"wrong type", "POST", body, []string{"application/json"}, false},
		{"repeated type", "POST", body, []string{media, media}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequestWithContext(t.Context(), tc.method, "/logout?logout_token=ignored&bad=%zz", strings.NewReader(tc.body))
			req.Header["Content-Type"] = tc.headers
			event, err := client.VerifyBackChannelLogout(req)
			if tc.valid {
				if err != nil || event.ClientID != fixture.config().ClientID || event.Issuer != fixtureIssuer || event.JWTID != "private-jti" {
					t.Fatal("verified event lost its registration", err)
				}
			} else if !errors.Is(err, web.ErrInvalidLogoutToken) || event != (web.LogoutEvent{}) {
				t.Fatal("invalid request yielded an event or wrong error")
			}
		})
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	req := httptest.NewRequestWithContext(ctx, http.MethodPost, "/", strings.NewReader(body))
	if _, err := client.VerifyBackChannelLogout(req); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
}
