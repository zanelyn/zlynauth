package resource_test

import (
	"context"
	"errors"
	"io"
	"net/http"
	"strconv"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/zanelyn/zlynauth"
	"github.com/zanelyn/zlynauth/resource"
)

func introspectionFixture(t *testing.T, inspect http.HandlerFunc) resource.IssuerConfig {
	t.Helper()
	const issuer = "https://issuer.example"
	mux := http.NewServeMux()
	mux.HandleFunc("GET /.well-known/oauth-authorization-server", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if _, err := io.WriteString(w, `{"issuer":"`+issuer+`","introspection_endpoint":"`+issuer+`/inspect"}`); err != nil {
			t.Error(err)
		}
	})
	mux.HandleFunc("POST /inspect", inspect)
	return resource.IssuerConfig{Issuer: issuer, Mode: resource.Introspection, HTTPClient: &http.Client{Transport: issuerTransport{mux}}}
}

func introspectionVerifier(t *testing.T, issuer *resource.Issuer, client, secret, audience string) *resource.Verifier {
	t.Helper()
	v, err := issuer.Verifier(resource.Config{Audience: audience, ClientID: client, ClientSecret: zlynauth.NewSecret(secret)})
	if err != nil {
		t.Fatal(err)
	}
	return v
}

func TestIntrospectionClientAuthenticationRejected(t *testing.T) {
	t.Parallel()
	const opaque, credential, diagnostic = "fixture-opaque-token", "fixture-client-secret", "fixture-upstream-diagnostic"
	for _, canceled := range []bool{false, true} {
		ctx, cancel := context.WithCancel(t.Context())
		cfg := introspectionFixture(t, func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("WWW-Authenticate", `Basic realm="`+diagnostic+`"`)
			w.WriteHeader(http.StatusUnauthorized)
			if _, err := io.WriteString(w, opaque+credential+diagnostic); err != nil {
				t.Error(err)
			}
		})
		if canceled {
			cfg.HTTPClient.Transport = cancelOnStatus{cfg.HTTPClient.Transport, http.StatusUnauthorized, cancel}
		}
		issuer, err := resource.Discover(t.Context(), cfg)
		if err != nil {
			cancel()
			t.Fatal(err)
		}
		v := introspectionVerifier(t, issuer, "catalog", credential, "catalog")
		_, err = v.VerifyAccessToken(ctx, opaque)
		cancel()
		if canceled {
			if err != context.Canceled { //nolint:errorlint // Caller cancellation is returned unchanged.
				t.Fatalf("canceled rejection returned %v", err)
			}
			continue
		}
		if !errors.Is(err, resource.ErrClientAuthenticationRejected) || !errors.Is(err, resource.ErrUnavailable) || errors.Is(err, resource.ErrInvalidToken) {
			t.Fatalf("client authentication rejection returned %v", err)
		}
		for _, private := range []string{opaque, credential, diagnostic} {
			if strings.Contains(err.Error(), private) {
				t.Fatal("rejection disclosed private details")
			}
		}
	}
}

// Deliver the response even though the caller cancels as its headers arrive.
type cancelOnStatus struct {
	http.RoundTripper
	status int
	cancel context.CancelFunc
}

func (c cancelOnStatus) RoundTrip(r *http.Request) (*http.Response, error) {
	resp, err := c.RoundTripper.RoundTrip(r)
	if err == nil && resp.StatusCode == c.status {
		c.cancel()
	}
	return resp, err
}

func TestIntrospectionRetryAfter(t *testing.T) {
	for _, tc := range []struct {
		name        string
		status      int
		values      []string
		date        time.Duration
		backoff     time.Duration
		cancelFirst bool
	}{
		{name: "seconds", values: []string{"2"}, backoff: 2 * time.Second},
		{name: "canceled at response", values: []string{"2"}, backoff: 2 * time.Second, cancelFirst: true},
		{name: "date", date: 3 * time.Second, backoff: 3 * time.Second},
		{name: "capped seconds", values: []string{"999999999999999999999999"}, backoff: time.Minute},
		{name: "capped date", date: time.Hour, backoff: time.Minute},
		{name: "missing"},
		{name: "malformed", values: []string{"123abc"}},
		{name: "signed", values: []string{"+2"}},
		{name: "zero", values: []string{"0"}},
		{name: "past date", date: -time.Second},
		{name: "repeated", values: []string{"2", "3"}},
		{name: "bad gateway", status: http.StatusBadGateway, values: []string{"2"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				calls := 0
				cfg := introspectionFixture(t, func(w http.ResponseWriter, _ *http.Request) {
					calls++
					if calls != 1 {
						w.Header().Set("Content-Type", "application/json")
						if _, err := io.WriteString(w, `{"active":true,"aud":"catalog"}`); err != nil {
							t.Error(err)
						}
						return
					}
					for _, value := range tc.values {
						w.Header().Add("Retry-After", value)
					}
					if tc.date != 0 {
						w.Header().Set("Retry-After", time.Now().Add(tc.date).UTC().Format(http.TimeFormat))
					}
					status := tc.status
					if status == 0 {
						status = http.StatusTooManyRequests
					}
					w.WriteHeader(status)
				})
				if tc.cancelFirst {
					cfg.HTTPClient.Transport = cancelOnStatus{cfg.HTTPClient.Transport, http.StatusTooManyRequests, cancel}
				}
				issuer, err := resource.Discover(t.Context(), cfg)
				if err != nil {
					t.Fatal(err)
				}
				v := introspectionVerifier(t, issuer, "catalog", "fixture", "catalog")
				want := resource.ErrUnavailable
				if tc.cancelFirst {
					want = context.Canceled
				}
				if _, err := v.VerifyAccessToken(ctx, "rejected"); !errors.Is(err, want) || calls != 1 {
					t.Fatalf("upstream failure returned %v after %d requests", err, calls)
				}
				if tc.backoff > 0 {
					time.Sleep(tc.backoff - time.Nanosecond)
					if _, err := v.VerifyAccessToken(t.Context(), "backoff"); !errors.Is(err, resource.ErrUnavailable) || calls != 1 {
						t.Fatalf("active backoff returned %v after %d requests", err, calls)
					}
					time.Sleep(time.Nanosecond)
				}
				if _, err := v.VerifyAccessToken(t.Context(), "retry"); err != nil || calls != 2 {
					t.Fatalf("retry returned %v after %d requests", err, calls)
				}
			})
		})
	}
}

func TestIntrospectionBackoffRegistrationIsolation(t *testing.T) {
	t.Parallel()
	calls := 0
	cfg := introspectionFixture(t, func(w http.ResponseWriter, r *http.Request) {
		calls++
		if r.PostFormValue("token") == "throttle" {
			w.Header().Set("Retry-After", "60")
			w.WriteHeader(http.StatusTooManyRequests)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		if _, err := io.WriteString(w, `{"active":true,"aud":["catalog","archive"]}`); err != nil {
			t.Error(err)
		}
	})
	issuer, err := resource.Discover(t.Context(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	first := introspectionVerifier(t, issuer, "catalog", "old-secret", "catalog")
	if _, err := first.VerifyAccessToken(t.Context(), "throttle"); !errors.Is(err, resource.ErrUnavailable) {
		t.Fatalf("throttle returned %v", err)
	}
	rotated := introspectionVerifier(t, issuer, "catalog", "new-secret", "archive")
	if _, err := rotated.VerifyAccessToken(t.Context(), "opaque"); !errors.Is(err, resource.ErrUnavailable) || calls != 1 {
		t.Fatalf("same registration returned %v after %d requests", err, calls)
	}
	other := introspectionVerifier(t, issuer, "other-client", "old-secret", "catalog")
	if _, err := other.VerifyAccessToken(t.Context(), "opaque"); err != nil || calls != 2 {
		t.Fatalf("other registration returned %v after %d requests", err, calls)
	}
	rediscovered, err := resource.Discover(t.Context(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	fresh := introspectionVerifier(t, rediscovered, "catalog", "old-secret", "catalog")
	if _, err := fresh.VerifyAccessToken(t.Context(), "opaque"); err != nil || calls != 3 {
		t.Fatalf("fresh discovery returned %v after %d requests", err, calls)
	}
}

func TestIntrospectionBackoffRegistrationLifetime(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		cfg := introspectionFixture(t, func(w http.ResponseWriter, r *http.Request) {
			value := r.PostFormValue("token")
			switch value {
			case "active":
				w.Header().Set("Content-Type", "application/json")
				if _, err := io.WriteString(w, `{"active":true,"aud":"catalog"}`); err != nil {
					t.Error(err)
				}
				return
			case "slow":
				time.Sleep(time.Second)
				value = "3"
			}
			w.Header().Set("Retry-After", value)
			w.WriteHeader(http.StatusTooManyRequests)
		})
		issuer, err := resource.Discover(t.Context(), cfg)
		if err != nil {
			t.Fatal(err)
		}
		checkCount := func(want int) {
			t.Helper()
			if got := resource.IntrospectionBackoffCount(issuer); got != want {
				t.Fatalf("issuer retained %d registrations, want %d", got, want)
			}
		}
		verify := func(client, token string, want error) {
			t.Helper()
			v := introspectionVerifier(t, issuer, client, "fixture", "catalog")
			if _, err := v.VerifyAccessToken(t.Context(), token); !errors.Is(err, want) {
				t.Fatalf("verification for %q returned %v, want %v", client, err, want)
			}
		}
		for id := range 100 {
			introspectionVerifier(t, issuer, strconv.Itoa(id), "fixture", "catalog")
		}
		checkCount(0)
		verify("healthy", "active", nil)
		verify("malformed", "invalid", resource.ErrUnavailable)
		checkCount(0)

		verify("still-limited", "5", resource.ErrUnavailable)
		verify("expires-in-flight", "2", resource.ErrUnavailable)
		verify("expires-on-read", "1", resource.ErrUnavailable)
		checkCount(3)
		time.Sleep(time.Second)
		verify("healthy", "active", nil)
		checkCount(2)
		verify("new-registration", "slow", resource.ErrUnavailable)
		checkCount(2)
		time.Sleep(3 * time.Second)
		verify("healthy", "active", nil)
		checkCount(0)
	})
}

func TestConcurrentIntrospectionThrottlingPreservesLaterDeadline(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		arrived := make(chan struct{})
		long, short := make(chan struct{}), make(chan struct{})
		cfg := introspectionFixture(t, func(w http.ResponseWriter, r *http.Request) {
			switch r.PostFormValue("token") {
			case "long":
				arrived <- struct{}{}
				<-long
				w.Header().Set("Retry-After", "10")
			case "short":
				arrived <- struct{}{}
				<-short
				w.Header().Set("Retry-After", "1")
			default:
				w.Header().Set("Content-Type", "application/json")
				if _, err := io.WriteString(w, `{"active":true,"aud":"catalog"}`); err != nil {
					t.Error(err)
				}
				return
			}
			w.WriteHeader(http.StatusTooManyRequests)
		})
		issuer, err := resource.Discover(t.Context(), cfg)
		if err != nil {
			t.Fatal(err)
		}
		v := introspectionVerifier(t, issuer, "catalog", "fixture", "catalog")
		result := make(chan error, 2)
		verify := func(token string) {
			_, err := v.VerifyAccessToken(t.Context(), token)
			result <- err
		}
		go verify("long")
		go verify("short")
		<-arrived
		<-arrived
		close(long)
		if err := <-result; !errors.Is(err, resource.ErrUnavailable) {
			t.Errorf("long throttle returned %v", err)
		}
		time.Sleep(time.Second)
		close(short)
		if err := <-result; !errors.Is(err, resource.ErrUnavailable) {
			t.Fatalf("short throttle returned %v", err)
		}
		time.Sleep(time.Second)
		if _, err := v.VerifyAccessToken(t.Context(), "retry"); !errors.Is(err, resource.ErrUnavailable) {
			t.Fatalf("backoff shortened after concurrent 429: %v", err)
		}
		time.Sleep(8 * time.Second)
		if _, err := v.VerifyAccessToken(t.Context(), "retry"); err != nil {
			t.Fatalf("retry after later deadline returned %v", err)
		}
	})
}
