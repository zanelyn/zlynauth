package resource_test

import (
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"testing/synctest"
	"time"

	"github.com/zanelyn/zlynauth/internal/josetest"
	"github.com/zanelyn/zlynauth/resource"
)

// A synchronous transport keeps discovery, JWKS and introspection on the test clock.
type issuerTransport struct{ mux *http.ServeMux }

func (s issuerTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	w := httptest.NewRecorder()
	s.mux.ServeHTTP(w, r)
	if err := r.Context().Err(); err != nil {
		return nil, err
	}
	return w.Result(), nil
}

func TestNumericDateBoundaries(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	mux, cfg := resourceIssuer(t)
	cfg.HTTPClient = &http.Client{Transport: issuerTransport{mux}}
	mux.HandleFunc("GET /keys", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if err := json.NewEncoder(w).Encode(josetest.KeySet{Keys: []josetest.Key{{Key: key.Public()}}}); err != nil {
			t.Error(err)
		}
	})
	synctest.Test(t, func(t *testing.T) {
		// The clock now has a nonzero fractional second so a rounding error
		// cannot pass at either exp or the inclusive early tolerance boundary.
		time.Sleep(123456789 * time.Nanosecond)
		now := time.Now()
		at := func(offset time.Duration) string {
			v := now.Add(offset)
			return fmt.Sprintf("%d.%09d", v.Unix(), v.Nanosecond())
		}
		v, err := makeVerifier(t, cfg, resource.Config{Audience: "catalog"}, resource.JWKS)
		if err != nil {
			t.Fatal(err)
		}
		for _, tc := range []struct {
			name, claim string
			num         string
			valid       bool
		}{
			{"one ns before exp", "exp", at(time.Nanosecond), true},
			{"equal exp", "exp", at(0), false},
			{"one ns after exp", "exp", at(-time.Nanosecond), false},
			{"one minute early nbf", "nbf", at(time.Minute), true},
			{"beyond early nbf", "nbf", at(time.Minute + time.Nanosecond), false},
			{"one minute early iat", "iat", at(time.Minute), true},
			{"beyond early iat", "iat", at(time.Minute + time.Nanosecond), false},
			{"overflow iat", "iat", "9223372036854775808", false},
			{"overflow nbf", "nbf", "1e19", false},
			{"negative overflow", "iat", "-9223372036854775809", false},
			{"overflow exponent", "iat", "1e99999999999", false},
			{"sub-nanosecond", "nbf", "1e-10", false},
			{"negative fraction", "iat", "-12345e-4", true},
			{"earliest instant", "iat", "-62135596800", true},
			{"before year one", "iat", "-62135596800.000000001", false},
			{"latest instant", "exp", "253402300799999999999e-9", true},
			{"after year 9999", "exp", "253402300800", false},
		} {
			claims := map[string]json.RawMessage{
				"iss": json.RawMessage(fmt.Sprintf("%q", cfg.Issuer)), "sub": json.RawMessage(`"person"`), "aud": json.RawMessage(`"catalog"`),
				"client_id": json.RawMessage(`"web"`), "jti": json.RawMessage(`"id"`), "active": json.RawMessage(`true`),
				"exp": json.RawMessage(at(time.Hour)), "iat": json.RawMessage(at(-time.Hour)),
			}
			claims[tc.claim] = json.RawMessage(tc.num)
			token := josetest.SignClaims(t, "RS256", key, map[string]any{"typ": "at+jwt"}, claims)
			g, err := v.VerifyAccessToken(t.Context(), token)
			if (err == nil) != tc.valid || !tc.valid && !errors.Is(err, resource.ErrInvalidToken) {
				t.Errorf("%s: expected valid=%v, got %v", tc.name, tc.valid, err)
			}
			if tc.name == "one ns before exp" && !g.Expiry.Equal(now.Add(time.Nanosecond)) {
				t.Errorf("lost fractional expiry: %s", g.Expiry)
			}
		}
	})
}

func TestIntrospectionNotBefore(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		now := time.Now()
		var notBefore, expiry time.Time
		cfg := introspectionFixture(t, func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			if _, err := fmt.Fprintf(w, `{"active":true,"aud":"catalog","nbf":%d,"exp":%d}`, notBefore.Unix(), expiry.Unix()); err != nil {
				t.Error(err)
			}
		})
		issuer, err := resource.Discover(t.Context(), cfg)
		if err != nil {
			t.Fatal(err)
		}
		v := introspectionVerifier(t, issuer, "catalog", "fixture", "catalog")
		for _, tc := range []struct {
			name              string
			notBefore, expiry time.Duration
			want              error
		}{
			{"within skew", time.Minute, 2 * time.Minute, nil},
			{"beyond skew before expiry", 61 * time.Second, 2 * time.Minute, resource.ErrInvalidToken},
			{"before expiry", 29 * time.Second, 30 * time.Second, nil},
			{"equal to expiry", 30 * time.Second, 30 * time.Second, resource.ErrInvalidToken},
			{"after expiry", 31 * time.Second, 30 * time.Second, resource.ErrInvalidToken},
		} {
			notBefore, expiry = now.Add(tc.notBefore), now.Add(tc.expiry)
			if _, err := v.VerifyAccessToken(t.Context(), "opaque"); !errors.Is(err, tc.want) {
				t.Errorf("%s: verification returned %v, want %v", tc.name, err, tc.want)
			}
		}
	})
}
