package web_test

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/url"
	"reflect"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/zanelyn/zlynauth"
	"github.com/zanelyn/zlynauth/web"
)

func checkLogoutRequest(t *testing.T, client *web.Client, cfg web.Config, endpoint, raw string, result web.CallbackResult) {
	t.Helper()
	if !client.SupportsProviderLogout() {
		t.Fatal("missing discovered logout")
	}
	state := "private logout & state+#?"
	opts := web.LogoutOptions{IDTokenHint: result.IDTokenHint, State: zlynauth.NewSecret(state)}
	request, err := client.PrepareLogout(opts)
	if err != nil {
		t.Fatal(err)
	}
	form := url.Values{
		"id_token_hint": {raw}, "state": {state}, "client_id": {cfg.ClientID}, "post_logout_redirect_uri": {cfg.PostLogoutRedirectURI},
	}
	if request.Endpoint() != endpoint || !reflect.DeepEqual(request.Form(), form) {
		t.Fatal("incorrect form POST")
	}
	encodedForm, err := url.ParseQuery(request.Form().Encode())
	if err != nil || !reflect.DeepEqual(encodedForm, form) {
		t.Fatal("incorrect form encoding")
	}
	request.Form().Set("state", "mutated")
	get, err := url.Parse(request.RedirectURL())
	if err != nil {
		t.Fatal("invalid logout URL")
	}
	form.Set("tenant", "a/b")
	form.Set("other", "fixed?")
	if !reflect.DeepEqual(get.Query(), form) || !strings.HasPrefix(request.RedirectURL(), endpoint+"&") {
		t.Fatal("incorrect GET parameters")
	}
	private := struct {
		options web.LogoutOptions
		request web.LogoutRequest
	}{opts, request}
	checkLogoutRedaction(t, []any{result, opts, opts.State, request, &opts, &request,
		struct{ R web.LogoutRequest }{request}, private, &private}, raw, state)

	withoutHint, err := client.PrepareLogout(web.LogoutOptions{})
	if err != nil || withoutHint.Form().Has("id_token_hint") || withoutHint.Form().Has("state") ||
		withoutHint.Form().Get("client_id") != cfg.ClientID || withoutHint.Form().Get("post_logout_redirect_uri") != cfg.PostLogoutRedirectURI {
		t.Fatal("logout with no hint or state", err)
	}
	maxState := strings.Repeat("é", 512)
	maxRequest, err := client.PrepareLogout(web.LogoutOptions{State: zlynauth.NewSecret(maxState)})
	if err != nil || maxRequest.Form().Get("state") != maxState {
		t.Fatal("logout did not preserve a 1024-byte state", err)
	}
	if _, err := client.PrepareLogout(web.LogoutOptions{State: zlynauth.NewSecret(maxState + "x")}); err == nil || strings.Contains(err.Error(), maxState) {
		t.Fatal("accepted or exposed oversize state")
	}

	cfg.PostLogoutRedirectURI = ""
	noRedirect, err := web.New(t.Context(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	if !noRedirect.SupportsProviderLogout() {
		t.Fatal("missing logout without redirect")
	}
	if _, err := noRedirect.PrepareLogout(opts); err == nil || strings.Contains(err.Error(), state) {
		t.Fatal("accepted or exposed state without post-logout redirect")
	}
	hintOnly, err := noRedirect.PrepareLogout(web.LogoutOptions{IDTokenHint: opts.IDTokenHint})
	if err != nil || hintOnly.Form().Has("post_logout_redirect_uri") {
		t.Fatal("logout hint without redirect", err)
	}
	for _, invalid := range []string{"private malformed token", raw + ".", raw + "\n"} {
		_, err := noRedirect.PrepareLogout(web.LogoutOptions{IDTokenHint: zlynauth.NewSecret(invalid)})
		if err == nil || strings.Contains(err.Error(), invalid) {
			t.Fatal("accepted or exposed an invalid hint")
		}
	}
	cfg.ClientID = "another-client"
	foreign, err := web.New(t.Context(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := foreign.PrepareLogout(web.LogoutOptions{IDTokenHint: opts.IDTokenHint}); err == nil {
		t.Fatal("forwarded a hint across clients")
	}
}

func checkLogoutRedaction(t *testing.T, values []any, secrets ...string) {
	t.Helper()
	for _, v := range values {
		var logs bytes.Buffer
		for _, handler := range []slog.Handler{slog.NewTextHandler(&logs, nil), slog.NewJSONHandler(&logs, nil)} {
			slog.New(handler).Info("logout", slog.Any("value", v))
		}
		encoded, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		output := fmt.Sprintf("%v %+v %#v %s %s", v, v, v, encoded, logs.String())
		for _, secret := range secrets {
			if strings.Contains(output, secret) {
				t.Fatalf("logout value %T exposed sensitive data", v)
			}
		}
	}
}

func TestUnavailableLogout(t *testing.T) {
	client, _ := discover(t, false)
	if client.SupportsProviderLogout() {
		t.Fatal("unadvertised provider logout")
	}
	r, err := client.PrepareLogout(web.LogoutOptions{})
	if !errors.Is(err, web.ErrLogoutUnavailable) || r.Endpoint() != "" || r.RedirectURL() != "" || len(r.Form()) != 0 {
		t.Fatal("unavailable logout returned a usable request", err)
	}
}

func TestInvalidPostLogoutRedirectURI(t *testing.T) {
	cfg := discoveryConfig(t, false)
	for _, uri := range []string{"http://app.example", "//app.example/finished", "https://user@app.example", "https://app.example/#",
		"https://app.example/?%73tate=collision", "https://app.example/a b", "https://app.example/?t=%", "https://app.example/?a=b;c"} {
		cfg.PostLogoutRedirectURI = uri
		if _, err := web.New(t.Context(), cfg); err == nil {
			t.Fatal("accepted invalid post-logout redirect")
		}
	}
}

func TestOfflineLogoutAfterKeyRotationAndExpiry(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	rotated, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	synctest.Test(t, func(t *testing.T) {
		s := &callbackIssuer{t: t, key: key, alg: zlynauth.ES256}
		got, err := s.signIn()
		if err != nil || got.IDTokenHint.Value() == "" {
			t.Fatal("callback did not issue a verified logout hint", err)
		}
		time.Sleep(2 * time.Hour)
		s.key = rotated
		client := s.client()
		s.offline = true
		req, err := client.PrepareLogout(web.LogoutOptions{IDTokenHint: got.IDTokenHint})
		if err != nil || req.Form().Get("id_token_hint") != got.IDTokenHint.Value() {
			t.Fatal("offline logout did not preserve the expired session hint after key rotation", err)
		}
	})
}

func TestOfflineLogoutHintValidation(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	s := &callbackIssuer{t: t, key: key, alg: zlynauth.ES256}
	client := s.client()
	s.offline = true
	const claims = `{"iss":"https://issuer.example","aud":"client","sub":"person"}`
	const kid = "fixture"
	for _, extra := range []string{`,"s\u0075b":"person"`, `,"extra":{"x":1,"\u0078":2}`, ",\"extra\":\"\xff\""} {
		payload := strings.TrimSuffix(claims, "}") + extra + "}"
		hint := signFixture(t, key, kid, s.alg, payload)
		req, err := client.PrepareLogout(web.LogoutOptions{IDTokenHint: zlynauth.NewSecret(hint)})
		if err == nil || req.Endpoint() != "" {
			t.Fatal("accepted malformed claims in a stored hint")
		}
	}
	raw := signFixture(t, key, kid, s.alg, claims)
	parts := strings.Split(raw, ".")
	header, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name   string
		size   int
		header bool
		valid  bool
	}{
		{"exact compact limit", 64 << 10, false, true}, {"above compact limit", 64<<10 + 1, false, false},
		{"exact header limit", 4 << 10, true, true}, {"above header limit", 4<<10 + 1, true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			kidValue, payload := kid, claims
			if tc.header {
				kidValue += strings.Repeat("x", tc.size-len(header))
			} else {
				encodedLength := tc.size - len(parts[0]) - len(parts[2]) - 2
				payload += strings.Repeat(" ", base64.RawURLEncoding.DecodedLen(encodedLength)-len(claims))
			}
			hint := signFixture(t, key, kidValue, s.alg, payload)
			size := len(hint)
			if tc.header {
				part, _, _ := strings.Cut(hint, ".")
				size = base64.RawURLEncoding.DecodedLen(len(part))
			}
			if size != tc.size {
				t.Fatalf("fixture size %d, want %d", size, tc.size)
			}
			req, err := client.PrepareLogout(web.LogoutOptions{IDTokenHint: zlynauth.NewSecret(hint)})
			if tc.valid {
				if err != nil || req.Form().Get("id_token_hint") != hint {
					t.Fatal("rejected boundary-sized hint", err)
				}
			} else if err == nil || req.Endpoint() != "" {
				t.Fatal("accepted oversized hint")
			}
		})
	}
}
