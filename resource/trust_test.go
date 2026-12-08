package resource_test

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/zanelyn/zlynauth"
	"github.com/zanelyn/zlynauth/internal/josetest"
	"github.com/zanelyn/zlynauth/resource"
)

// Canceling a cold lookup leaves the issuer's in-flight fetch available to both audiences.
func TestSharedKeyCacheAfterCanceledLookup(t *testing.T) {
	t.Parallel()
	mux, cfg := resourceIssuer(t)
	cfg.Mode = resource.JWKS
	issuer, err := resource.Discover(t.Context(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	first, err := issuer.Verifier(resource.Config{Audience: "catalog"})
	if err != nil {
		t.Fatal(err)
	}
	second, err := issuer.Verifier(resource.Config{Audience: "archive"})
	if err != nil {
		t.Fatal(err)
	}
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	var requests atomic.Uint32
	started := make(chan struct{})
	release := make(chan struct{})
	releaseFetch := sync.OnceFunc(func() { close(release) })
	t.Cleanup(releaseFetch)
	mux.HandleFunc("GET /keys", func(w http.ResponseWriter, r *http.Request) {
		if requests.Add(1) == 1 {
			close(started)
			select {
			case <-release:
			case <-r.Context().Done():
				t.Error("canceling the verifier canceled the shared fetch")
				return
			}
		}
		w.Header().Set("Content-Type", "application/json")
		if err := json.NewEncoder(w).Encode(josetest.KeySet{Keys: []josetest.Key{{Key: &key.PublicKey}}}); err != nil {
			t.Error(err)
		}
	})
	claims := fixtureAccessClaims{Issuer: cfg.Issuer, Subject: "person", ID: "id", Audience: []string{"catalog", "archive"},
		IssuedAt: time.Now().Unix(), Expiry: time.Now().Add(time.Hour).Unix(), ClientID: "client"}
	token := signAccess(t, key, "at+jwt", claims)
	deadline, stop := context.WithTimeout(t.Context(), 3*time.Second)
	defer stop()
	ctx, cancel := context.WithCancel(deadline)
	defer cancel()
	done := make(chan error, 1)
	go func() { _, err := first.VerifyAccessToken(ctx, token); done <- err }()
	select {
	case <-started:
	case err := <-done:
		t.Fatalf("key lookup returned before the issuer received it: %v", err)
	case <-deadline.Done():
		t.Fatal("key lookup did not reach the issuer")
	}
	cancel()
	select {
	case err = <-done:
	case <-deadline.Done():
		t.Fatal("canceled key lookup did not return")
	}
	releaseFetch()
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled key lookup: %v", err)
	}
	var group sync.WaitGroup
	for range 8 {
		for _, verifier := range []*resource.Verifier{first, second} {
			group.Go(func() {
				if _, err := verifier.VerifyAccessToken(deadline, token); err != nil {
					t.Errorf("shared lookup: %v", err)
				}
			})
		}
	}
	group.Wait()
	if n := requests.Load(); n != 1 {
		t.Errorf("shared key requests: %d, want 1", n)
	}
}

func TestIntrospectionRedirectNeverForwardsCredentials(t *testing.T) {
	t.Parallel()
	mux, cfg := resourceIssuer(t)
	var forwarded atomic.Bool
	other := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		forwarded.Store(true)
		w.WriteHeader(http.StatusForbidden)
	}))
	t.Cleanup(other.Close)
	mux.HandleFunc("POST /inspect", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, other.URL, http.StatusTemporaryRedirect)
	})
	const sensitive = "private-fixture-value"
	v, err := makeVerifier(t, cfg, resource.Config{Audience: "catalog", ClientID: "catalog", ClientSecret: zlynauth.NewSecret(sensitive)}, resource.Introspection)
	if err != nil {
		t.Fatal(err)
	}
	_, err = v.VerifyAccessToken(t.Context(), sensitive)
	if !errors.Is(err, resource.ErrUnavailable) || strings.Contains(err.Error(), sensitive) || forwarded.Load() {
		t.Fatalf("introspection redirect: forwarded=%t err=%v", forwarded.Load(), err)
	}
}

func TestIntrospectionEndpointFixedQuery(t *testing.T) {
	for _, tc := range []struct {
		query string
		want  bool
	}{{"tenant=books", true}, {"%74oken=fixed", false}, {"client_secret=fixed", false}} {
		t.Run(tc.query, func(t *testing.T) {
			mux := http.NewServeMux()
			server := httptest.NewTLSServer(mux)
			t.Cleanup(server.Close)
			mux.HandleFunc("GET /.well-known/oauth-authorization-server", func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				if err := json.NewEncoder(w).Encode(map[string]string{
					"issuer": server.URL, "introspection_endpoint": server.URL + "/inspect?" + tc.query,
				}); err != nil {
					t.Error(err)
				}
			})
			_, err := resource.Discover(t.Context(), resource.IssuerConfig{Issuer: server.URL, Mode: resource.Introspection, HTTPClient: server.Client()})
			if (err == nil) != tc.want {
				t.Fatalf("discovery returned %v, want success %t", err, tc.want)
			}
		})
	}
}

func TestDiscoveryIntrospectionAuthMethods(t *testing.T) {
	const endpoints = `,"introspection_endpoint":"https://issuer.example/inspect","jwks_uri":"https://issuer.example/keys"`
	const field = `,"introspection_endpoint_auth_methods_supported":`
	for _, tc := range []struct {
		name, member        string
		introspection, jwks bool
	}{
		{"omitted", "", true, true},
		{"signed authorization requests required", `,"require_signed_request_object":true`, true, true},
		{"null", field + `null`, false, false},
		{"empty array", field + `[]`, false, false},
		{"scalar", field + `"client_secret_basic"`, false, false},
		{"object", field + `{}`, false, false},
		{"basic", field + `["client_secret_basic"]`, true, true},
		{"multiple", field + `["private_key_jwt","client_secret_basic"]`, true, true},
		{"different method", field + `["private_key_jwt"]`, false, true},
		{"null element", field + `["client_secret_basic",null]`, false, false},
		{"numeric element", field + `["client_secret_basic",1]`, false, false},
		{"wrong-case method", field + `["CLIENT_SECRET_BASIC"]`, false, true},
		{"wrong-case member", `,"Introspection_endpoint_auth_methods_supported":null`, true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			checkResourceDiscovery(t, resource.Introspection, endpoints+tc.member, tc.introspection)
			checkResourceDiscovery(t, resource.JWKS, endpoints+tc.member, tc.jwks)
		})
	}
}

func TestDiscoveryEndpoints(t *testing.T) {
	for _, endpoint := range []struct {
		field, mode, other string
	}{
		{"introspection_endpoint", resource.Introspection, `,"jwks_uri":"https://issuer.example/keys"`},
		{"jwks_uri", resource.JWKS, `,"introspection_endpoint":"https://issuer.example/inspect"`},
	} {
		t.Run(endpoint.field, func(t *testing.T) {
			field := `,"` + endpoint.field + `":`
			const validURL = `"https://issuer.example/endpoint?tenant=books"`
			for _, tc := range []struct {
				name, member   string
				omitted, valid bool
			}{
				{"omitted", "", true, true},
				{"wrong-case member", strings.ToUpper(field) + validURL, true, true},
				{"valid endpoint", field + validURL, false, true},
				{"duplicate", field + validURL + field + validURL, false, false},
				{"null", field + `null`, false, false},
				{"non-string", field + `[]`, false, false},
				{"empty", field + `""`, false, false},
				{"relative", field + `"/endpoint"`, false, false},
				{"HTTP", field + `"http://issuer.example/endpoint"`, false, false},
				{"userinfo", field + `"https://user@issuer.example/endpoint"`, false, false},
				{"fragment", field + `"https://issuer.example/endpoint#fragment"`, false, false},
				{"invalid query escape", field + `"https://issuer.example/endpoint?tenant=%"`, false, false},
			} {
				t.Run(tc.name, func(t *testing.T) {
					for _, mode := range []string{resource.Introspection, resource.JWKS} {
						want := tc.valid && (!tc.omitted || mode != endpoint.mode)
						checkResourceDiscovery(t, mode, endpoint.other+tc.member, want)
					}
				})
			}
		})
	}
	const reservedQuery = `,"jwks_uri":"https://issuer.example/keys","introspection_endpoint":"https://issuer.example/inspect?%74oken=fixed"`
	for _, mode := range []string{resource.Introspection, resource.JWKS} {
		checkResourceDiscovery(t, mode, reservedQuery, false)
	}
}

func checkResourceDiscovery(t *testing.T, mode, members string, valid bool) {
	t.Helper()
	const issuer = "https://issuer.example"
	mux := http.NewServeMux()
	mux.HandleFunc("GET /.well-known/oauth-authorization-server", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if _, err := io.WriteString(w, `{"issuer":"`+issuer+`"`+members+`}`); err != nil {
			t.Error(err)
		}
	})
	_, err := resource.Discover(t.Context(), resource.IssuerConfig{
		Issuer: issuer, Mode: mode, HTTPClient: &http.Client{Transport: issuerTransport{mux}},
	})
	if (err == nil) != valid {
		t.Errorf("%s discovery returned %v, want success %t", mode, err, valid)
	}
}

func TestIntrospectionRegistrationCredentials(t *testing.T) {
	t.Parallel()
	cfg := introspectionFixture(t, func(w http.ResponseWriter, _ *http.Request) {
		t.Error("registration validation sent an introspection request")
		w.WriteHeader(http.StatusBadRequest)
	})
	issuer, err := resource.Discover(t.Context(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, value string
		valid       bool
	}{
		{"printable ASCII", ` !"~ `, true},
		{"only space", " ", true},
		{"empty", "", false},
		{"tab", "local\tid", false},
		{"newline", "local\nid", false},
		{"delete", "local\x7fid", false},
		{"non-ASCII", "localé", false},
		{"invalid UTF-8", "local\xff", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for _, reg := range []resource.Config{
				{Audience: "catalog", ClientID: tc.value, ClientSecret: zlynauth.NewSecret("fixture")},
				{Audience: "catalog", ClientID: "catalog", ClientSecret: zlynauth.NewSecret(tc.value)},
			} {
				if err := reg.Validate(resource.Introspection); (err == nil) != tc.valid {
					t.Errorf("Validate returned %v, want success %t", err, tc.valid)
				}
				if verifier, err := issuer.Verifier(reg); (err == nil) != tc.valid || (verifier != nil) != tc.valid {
					t.Errorf("Verifier returned %v, want success %t", err, tc.valid)
				}
			}
		})
	}
}

func TestIntrospectionCapacitySharedAcrossAudiences(t *testing.T) {
	t.Parallel()
	t.Run("default", func(t *testing.T) { testIntrospectionCapacity(t, 0, 16) })
	t.Run("configured", func(t *testing.T) { testIntrospectionCapacity(t, 2, 2) })
}

func testIntrospectionCapacity(t *testing.T, configured, capacity int) {
	t.Helper()
	mux, cfg := resourceIssuer(t)
	cfg.Mode = resource.Introspection
	cfg.MaxConcurrentIntrospections = configured
	cfg.HTTPClient = &http.Client{Transport: issuerTransport{mux}}
	var calls atomic.Int32
	started := make(chan struct{}, capacity)
	mux.HandleFunc("POST /inspect", func(w http.ResponseWriter, r *http.Request) {
		if int(calls.Add(1)) <= capacity {
			started <- struct{}{}
			<-r.Context().Done()
			return
		}
		w.Header().Set("Content-Type", "application/json")
		if err := json.NewEncoder(w).Encode(map[string]any{"active": true, "aud": "other"}); err != nil {
			t.Error(err)
		}
	})
	i, err := resource.Discover(t.Context(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	makeAudience := func(aud string) *resource.Verifier {
		v, err := i.Verifier(resource.Config{Audience: aud, ClientID: aud, ClientSecret: zlynauth.NewSecret("fixture")})
		if err != nil {
			t.Fatal(err)
		}
		return v
	}
	first, second := makeAudience("catalog"), makeAudience("other")
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	var group sync.WaitGroup
	for range cap(started) {
		group.Go(func() {
			if _, err := first.VerifyAccessToken(ctx, "occupied"); !errors.Is(err, context.Canceled) {
				t.Errorf("canceled request returned %v", err)
			}
		})
	}
	deadline, stop := context.WithTimeout(t.Context(), 3*time.Second)
	defer stop()
	for range cap(started) {
		select {
		case <-started:
		case <-deadline.Done():
			t.Fatal("did not fill issuer capacity")
		}
	}
	if _, err := second.VerifyAccessToken(deadline, "overload"); !errors.Is(err, resource.ErrUnavailable) || int(calls.Load()) != capacity {
		t.Fatalf("overload returned %v after %d upstream calls", err, calls.Load())
	}
	canceled, stopCanceled := context.WithCancel(t.Context())
	stopCanceled()
	if _, err := second.VerifyAccessToken(canceled, "canceled"); !errors.Is(err, context.Canceled) || int(calls.Load()) != capacity {
		t.Fatalf("canceled overflow returned %v after %d upstream calls", err, calls.Load())
	}
	cancel()
	group.Wait()
	if _, err := second.VerifyAccessToken(t.Context(), "retry"); err != nil || int(calls.Load()) != capacity+1 {
		t.Errorf("retry after cancellation returned %v after %d upstream calls", err, calls.Load())
	}
}

func TestInvalidIntrospectionCapacityMakesNoRequest(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name, mode string
		limit      int
	}{
		{"negative introspection", resource.Introspection, -1},
		{"positive JWKS", resource.JWKS, 1},
		{"negative JWKS", resource.JWKS, -1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			transport := new(unexpectedTransport)
			cfg := resource.IssuerConfig{Issuer: "https://issuer.example", Mode: tc.mode,
				MaxConcurrentIntrospections: tc.limit, HTTPClient: &http.Client{Transport: transport}}
			if err := cfg.Validate(); err == nil {
				t.Fatal("Validate accepted invalid capacity")
			}
			if _, err := resource.Discover(t.Context(), cfg); err == nil || transport.calls.Load() != 0 {
				t.Fatalf("Discover returned %v after %d requests", err, transport.calls.Load())
			}
		})
	}
}

func TestResourceCallerAndHTTPDeadlines(t *testing.T) {
	const issuer = "https://issuer.example"
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	jwtToken := signAccess(t, key, "at+jwt", fixtureAccessClaims{})
	for _, path := range []string{"/.well-known/oauth-authorization-server", "/inspect", "/keys"} {
		for _, deadline := range []string{"caller", "HTTP"} {
			t.Run(path+"/"+deadline, func(t *testing.T) {
				synctest.Test(t, func(t *testing.T) {
					mux := http.NewServeMux()
					upstreamDone := make(chan struct{})
					mux.HandleFunc(path, func(_ http.ResponseWriter, req *http.Request) {
						<-req.Context().Done()
						close(upstreamDone)
					})
					if path != "/.well-known/oauth-authorization-server" {
						mux.HandleFunc("GET /.well-known/oauth-authorization-server", func(w http.ResponseWriter, _ *http.Request) {
							w.Header().Set("Content-Type", "application/json")
							if err := json.NewEncoder(w).Encode(map[string]string{"issuer": issuer, "introspection_endpoint": issuer + "/inspect", "jwks_uri": issuer + "/keys"}); err != nil {
								t.Error(err)
							}
						})
					}
					cfg := resource.IssuerConfig{Issuer: issuer, Mode: resource.JWKS, HTTPClient: &http.Client{Transport: issuerTransport{mux}, Timeout: 2 * time.Second}}
					reg := resource.Config{Audience: "catalog"}
					token := jwtToken
					if path == "/inspect" {
						cfg.Mode, token = resource.Introspection, "opaque"
						reg.ClientID, reg.ClientSecret = "reader", zlynauth.NewSecret("fixture")
					}
					ctx := t.Context()
					if deadline == "caller" {
						var cancel context.CancelFunc
						ctx, cancel = context.WithTimeout(ctx, time.Second)
						defer cancel()
					}
					i, err := resource.Discover(ctx, cfg)
					if err == nil {
						v, verifierErr := i.Verifier(reg)
						if verifierErr != nil {
							t.Fatal(verifierErr)
						}
						_, err = v.VerifyAccessToken(ctx, token)
					}
					if !errors.Is(err, context.DeadlineExceeded) || errors.Is(err, resource.ErrUnavailable) != (deadline == "HTTP") {
						t.Fatalf("unexpected error for %s deadline: %v", deadline, err)
					}
					if deadline == "caller" && err != ctx.Err() { //nolint:errorlint // The caller gets the exact context error.
						t.Fatal("caller deadline was wrapped")
					}
					if path == "/keys" && deadline == "caller" {
						// The shared fetch runs until its own HTTP deadline.
						<-upstreamDone
					}
				})
			})
		}
	}
}

func TestResourceClaimJSON(t *testing.T) {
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
	var document string
	mux.HandleFunc("POST /inspect", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if _, err := io.WriteString(w, document); err != nil {
			t.Error(err)
		}
	})
	for _, mode := range []string{resource.JWKS, resource.Introspection} {
		reg := resource.Config{Audience: "catalog"}
		want := resource.ErrInvalidToken
		if mode == resource.Introspection {
			reg.ClientID, reg.ClientSecret = "reader", zlynauth.NewSecret("fixture")
			want = resource.ErrUnavailable
		}
		v, err := makeVerifier(t, cfg, reg, mode)
		if err != nil {
			t.Fatal(err)
		}
		for _, tc := range []struct {
			name, members, wantSubject string
		}{
			{"invalid subject", "\"sub\":\"person\xff\",\"aud\":\"catalog\"", ""},
			{"literal replacement", `"sub":"person�","aud":"catalog"`, "person\ufffd"},
			{"alternate case ignored", `"sub":"person","aud":"catalog","SUB":[],"AUD":null`, "person"},
			{"escaped duplicate", `"sub":"person","s\u0075b":"person","aud":"catalog"`, ""},
			{"malformed audience member", `"sub":"person","aud":["catalog",null]`, ""},
			{"invalid Unicode in audience", `"sub":"person","aud":["catalog","\ud800"]`, ""},
			{"duplicate in unknown claim", `"sub":"person","aud":"catalog","extension":{"x":0,"\u0078":1}`, ""},
			{"duplicate in confirmation", `"sub":"person","aud":"catalog","cnf":{"x":0,"\u0078":1}`, ""},
		} {
			t.Run(mode+"/"+tc.name, func(t *testing.T) {
				document = fmt.Sprintf(`{"active":true,"iss":%q,%s,"jti":"id","client_id":"reader","exp":%d,"iat":%d}`, cfg.Issuer, tc.members, time.Now().Add(time.Hour).Unix(), time.Now().Unix())
				token := "opaque"
				if mode == resource.JWKS {
					token = josetest.Sign(t, "RS256", key, map[string]any{"typ": "at+jwt"}, []byte(document))
				}
				grant, err := v.VerifyAccessToken(t.Context(), token)
				if tc.wantSubject != "" {
					if err != nil || grant.Subject != tc.wantSubject {
						t.Fatalf("subject %q, error %v", grant.Subject, err)
					}
				} else if !errors.Is(err, want) || !reflect.ValueOf(grant).IsZero() {
					t.Fatalf("invalid claims returned grant %v, error %v", grant, err)
				}
			})
		}
	}
}

func TestAccessTokenPreflightBeforeKeyLookup(t *testing.T) {
	t.Parallel()
	mux, cfg := resourceIssuer(t)
	mux.HandleFunc("GET /keys", func(w http.ResponseWriter, _ *http.Request) {
		t.Error("rejected compact token reached the JWKS endpoint")
		w.WriteHeader(http.StatusServiceUnavailable)
	})
	v, err := makeVerifier(t, cfg, resource.Config{Audience: "catalog"}, resource.JWKS)
	if err != nil {
		t.Fatal(err)
	}
	header := func(value string) string { return base64.RawURLEncoding.EncodeToString([]byte(value)) }
	const valid = `{"alg":"RS256","typ":"at+jwt"}`
	signature := base64.RawURLEncoding.EncodeToString(make([]byte, 256))
	for _, token := range []string{
		header(valid) + "." + strings.Repeat("A", 64<<10) + "." + signature,
		header(valid+strings.Repeat(" ", 4<<10)) + ".e30." + signature,
		header(`{"alg":"RS256","typ":"at+jwt","jku":"https://issuer.example/keys"}`) + ".e30." + signature,
	} {
		if _, err := v.VerifyAccessToken(t.Context(), token); !errors.Is(err, resource.ErrInvalidToken) {
			t.Errorf("expected invalid access token, got %v", err)
		}
	}
}

func TestBearerPreflightBeforeIntrospection(t *testing.T) {
	t.Parallel()
	mux, cfg := resourceIssuer(t)
	cfg.HTTPClient = &http.Client{Transport: issuerTransport{mux}}
	calls := 0
	mux.HandleFunc("POST /inspect", func(w http.ResponseWriter, r *http.Request) {
		calls++
		if len(r.PostFormValue("token")) != 64<<10 {
			t.Error("unexpected token length at issuer")
		}
		w.Header().Set("Content-Type", "application/json")
		if err := json.NewEncoder(w).Encode(map[string]any{"active": true, "aud": "catalog"}); err != nil {
			t.Error(err)
		}
	})
	v, err := makeVerifier(t, cfg, resource.Config{
		Audience: "catalog", ClientID: "catalog", ClientSecret: zlynauth.NewSecret("fixture"),
	}, resource.Introspection)
	if err != nil {
		t.Fatal(err)
	}
	opaque := strings.Repeat("A", 64<<10)
	for _, invalid := range []string{"", "two words", "with\nnewline", "a=b", "non-ascii-é", opaque + "A"} {
		if _, err := v.VerifyAccessToken(t.Context(), invalid); !errors.Is(err, resource.ErrInvalidToken) || calls != 0 {
			t.Fatalf("invalid Bearer credential returned %v after %d requests", err, calls)
		}
	}
	if _, err := v.VerifyAccessToken(t.Context(), opaque); err != nil || calls != 1 {
		t.Fatalf("opaque token at limit returned %v after %d requests", err, calls)
	}
}
