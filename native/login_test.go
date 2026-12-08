package native

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/zanelyn/zlynauth"
)

func TestCallbackBindsHostStateIssuerAndCode(t *testing.T) {
	const host, issuer = "127.0.0.1:45678", "https://issuer.example/path"
	for _, tc := range []struct {
		name, host, query string
		advertised        bool
		consumed          bool
		want              error
	}{
		{"wrong host", "localhost:45678", "state=one&code=c&iss=" + issuer, true, false, nil},
		{"wrong state with denial", host, "state=two&error=access_denied&iss=" + issuer, true, false, nil},
		{"duplicate state", host, "state=one&state=one&code=c&iss=" + issuer, true, false, nil},
		{"missing issuer", host, "state=one&code=c", true, false, nil},
		{"missing issuer on error", host, "state=one&error=access_denied", true, false, nil},
		{"wrong issuer", host, "state=one&code=c&iss=" + issuer + "/", true, false, nil},
		{"wrong issuer on error", host, "state=one&error=access_denied&iss=https://other.example", true, false, nil},
		{"duplicate issuer", host, "state=one&error=access_denied&iss=" + issuer + "&iss=" + issuer, true, false, nil},
		{"undeclared issuer on success", host, "state=one&code=c&iss=" + issuer, false, false, nil},
		{"undeclared issuer on error", host, "state=one&error=access_denied&iss=" + issuer, false, false, nil},
		{"denied", host, "state=one&error=access_denied&iss=" + issuer, true, true, ErrAccessDenied},
		{"temporarily unavailable", host, "state=one&error=temporarily_unavailable&iss=" + issuer, true, true, ErrIssuerUnavailable},
		{"extension error with space", host, "state=one&error=private+message&iss=" + issuer, true, true, ErrInvalidResponse},
		{"empty code", host, "state=one&code=&iss=" + issuer, true, false, nil},
		{"non-ASCII code", host, "state=one&code=%C3%A9&iss=" + issuer, true, false, nil},
		{"control in code", host, "state=one&code=c%1F&iss=" + issuer, true, false, nil},
		{"DEL in code", host, "state=one&code=c%7F&iss=" + issuer, true, false, nil},
		{"code syntax boundaries", host, "state=one&code=%20~&iss=" + issuer, true, true, nil},
		{"duplicate code", host, "state=one&code=c&code=c&iss=" + issuer, true, false, nil},
		{"duplicate error", host, "state=one&error=access_denied&error=access_denied&iss=" + issuer, true, false, nil},
		{"duplicate error detail", host, "state=one&error=access_denied&error_uri=a&error_uri=b&iss=" + issuer, true, false, nil},
		{"code with denial", host, "state=one&code=c&error=access_denied&iss=" + issuer, true, false, nil},
		{"success without advertised iss", host, "state=one&code=c", false, true, nil},
		{"error without advertised iss", host, "state=one&error=access_denied", false, true, ErrAccessDenied},
		{"valid issuer", host, "state=one&code=c&iss=" + url.QueryEscape(issuer), true, true, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			replies := make(chan callback, 1)
			handler := callbackHandler(host, "/callback", "one", issuer, tc.advertised, replies)
			request := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "http://"+tc.host+"/callback?"+tc.query, nil)
			w := httptest.NewRecorder()
			handler.ServeHTTP(w, request)
			if (w.Code == http.StatusOK) != (tc.consumed && tc.want == nil) || (len(replies) != 0) != tc.consumed {
				t.Fatalf("callback returned status %d, replies %d", w.Code, len(replies))
			}
			if tc.consumed {
				reply := <-replies
				if !errors.Is(reply.err, tc.want) {
					t.Fatalf("callback error = %v, want %v", reply.err, tc.want)
				}
				handler.ServeHTTP(httptest.NewRecorder(), request)
				if len(replies) != 0 {
					t.Fatal("replayed callback delivered a second result")
				}
			} else {
				nextQuery := "state=one&code=valid"
				if tc.advertised {
					nextQuery += "&iss=" + issuer
				}
				next := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "http://"+host+"/callback?"+nextQuery, nil)
				handler.ServeHTTP(httptest.NewRecorder(), next)
				if len(replies) != 1 || (<-replies).code != "valid" {
					t.Fatal("malformed callback consumed the login attempt")
				}
			}
		})
	}
}

func TestDiscoveryRejectsMismatchedMetadata(t *testing.T) {
	type discoveryCase struct{ name, operation, field, value string }
	cases := []discoveryCase{
		{"mismatched issuer", "login", "issuer", `"https://other.example"`},
		{"insecure token endpoint", "login", "token_endpoint", `"http://id.example/token"`},
		{"out-of-range authorization port", "login", "authorization_endpoint", `"https://issuer.example:65536/authorize"`},
		{"wrong-case authorization endpoint", "login", "Authorization_endpoint", `"ISSUER/authorize"`},
		{"reserved authorization parameter", "login", "authorization_endpoint", `"ISSUER/authorize?%72esource=other"`},
		{"fixed request object", "login", "authorization_endpoint", `"ISSUER/authorize?tenant=one&request=fixed"`},
		{"fixed request URI", "login", "authorization_endpoint", `"ISSUER/authorize?tenant=one&%72equest_uri="`},
		{"unsupported response mode", "login", "response_modes_supported", `["form_post"]`},
		{"missing response types", "login", "response_types_supported", ""},
		{"unsupported response type", "login", "response_types_supported", `["token"]`},
		{"missing token auth methods for login", "login", "token_endpoint_auth_methods_supported", ""},
		{"insecure revocation", "revoke", "revocation_endpoint", `"http://id.example/revoke"`},
		{"null revocation endpoint", "revoke", "revocation_endpoint", `null`},
		{"empty revocation endpoint", "revoke", "revocation_endpoint", `""`},
		{"wrong revocation endpoint type", "revoke", "revocation_endpoint", `[]`},
		{"missing revocation auth methods", "revoke", "revocation_endpoint_auth_methods_supported", ""},
		{"authenticated revocation only", "revoke", "revocation_endpoint_auth_methods_supported", `["client_secret_basic"]`},
		{"missing refresh grant list", "refresh", "grant_types_supported", ""},
		{"unavailable refresh grant", "refresh", "grant_types_supported", `["authorization_code"]`},
		{"unavailable login grant", "login", "grant_types_supported", `["refresh_token"]`},
		{"missing token auth methods for refresh", "refresh", "token_endpoint_auth_methods_supported", ""},
		{"authenticated token exchange only", "refresh", "token_endpoint_auth_methods_supported", `["client_secret_basic"]`},
	}
	for _, op := range []struct {
		name   string
		fields []string
	}{
		{"login", []string{"grant_types_supported", "token_endpoint_auth_methods_supported", "response_types_supported", "response_modes_supported", "code_challenge_methods_supported"}},
		{"refresh", []string{"grant_types_supported", "token_endpoint_auth_methods_supported"}},
		{"revoke", []string{"revocation_endpoint_auth_methods_supported"}},
	} {
		for _, field := range op.fields {
			for _, value := range []string{
				`null`, `[]`, `"none"`, `["none","code","query","authorization_code","refresh_token","S256",42]`,
				`["none","code","query","authorization_code","refresh_token","S256",null]`,
			} {
				cases = append(cases, discoveryCase{op.name + "/" + field + "/" + value, op.name, field, value})
			}
		}
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			mux := http.NewServeMux()
			srv := httptest.NewTLSServer(mux)
			t.Cleanup(srv.Close)
			issuer := srv.URL + "/path/"
			metadata := map[string]any{
				"issuer": issuer, "authorization_endpoint": srv.URL + "/authorize",
				"token_endpoint": srv.URL + "/token", "revocation_endpoint": srv.URL + "/revoke",
				"response_types_supported": []string{"code"}, "response_modes_supported": []string{"query"},
				"grant_types_supported":                      []string{"authorization_code", "refresh_token"},
				"token_endpoint_auth_methods_supported":      []string{"none"},
				"revocation_endpoint_auth_methods_supported": []string{"none"},
				"code_challenge_methods_supported":           []string{"S256"},
			}
			if tc.field == "Authorization_endpoint" {
				delete(metadata, "authorization_endpoint")
			}
			if tc.value == "" {
				delete(metadata, tc.field)
			} else {
				metadata[tc.field] = json.RawMessage(strings.ReplaceAll(tc.value, "ISSUER", srv.URL))
			}
			mux.HandleFunc("GET /.well-known/oauth-authorization-server/path", func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				if err := json.NewEncoder(w).Encode(metadata); err != nil {
					t.Error(err)
				}
			})
			mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
				t.Errorf("contacted issuer endpoint with incompatible metadata: %s", r.URL.Path)
				http.NotFound(w, r)
			})
			client, err := New(Config{Issuer: issuer, ClientID: "native", Resource: "https://library.example/books", HTTPClient: srv.Client()})
			if err != nil {
				t.Fatal(err)
			}
			switch tc.operation {
			case "login":
				_, err = client.Login(t.Context(), func(context.Context, string) error {
					t.Error("opened the browser with incompatible metadata")
					return errors.New("unexpected browser request")
				})
			case "revoke":
				err = client.Revoke(t.Context(), Credentials{AccessToken: zlynauth.NewSecret("test")})
			case "refresh":
				_, err = client.Refresh(t.Context(), Credentials{RefreshToken: zlynauth.NewSecret("test")}, RefreshOptions{})
			}
			if !errors.Is(err, ErrInvalidResponse) {
				t.Fatalf("%s returned %v, want ErrInvalidResponse", tc.operation, err)
			}
		})
	}
}

func TestLoginBrowserAuthorizationCapabilities(t *testing.T) {
	const s256 = `,"code_challenge_methods_supported":["S256"]`
	const requiresPAR = `,"require_pushed_authorization_requests":`
	const requiresSignedRequestObject = `,"require_signed_request_object":`
	for _, tc := range []struct {
		name, fields string
		want         error
	}{
		{"omitted PKCE", "", ErrInvalidResponse},
		{"plain only", `,"code_challenge_methods_supported":["plain"]`, ErrInvalidResponse},
		{"S256 with omitted PAR, response mode and grant type", s256, ErrAccessDenied},
		{"optional PAR", s256 + requiresPAR + "false", ErrAccessDenied},
		{"required PAR", s256 + requiresPAR + "true", ErrInvalidResponse},
		{"null PAR requirement", s256 + requiresPAR + "null", ErrInvalidResponse},
		{"string PAR requirement", s256 + requiresPAR + `"false"`, ErrInvalidResponse},
		{"optional signed request object", s256 + requiresSignedRequestObject + "false", ErrAccessDenied},
		{"required signed request object", s256 + requiresSignedRequestObject + "true", ErrInvalidResponse},
		{"null signed request object requirement", s256 + requiresSignedRequestObject + "null", ErrInvalidResponse},
		{"string signed request object requirement", s256 + requiresSignedRequestObject + `"false"`, ErrInvalidResponse},
		{"number signed request object requirement", s256 + requiresSignedRequestObject + "0", ErrInvalidResponse},
		{"array signed request object requirement", s256 + requiresSignedRequestObject + "[]", ErrInvalidResponse},
		{"object signed request object requirement", s256 + requiresSignedRequestObject + "{}", ErrInvalidResponse},
	} {
		t.Run(tc.name, func(t *testing.T) {
			mux := http.NewServeMux()
			issuer := httptest.NewTLSServer(mux)
			t.Cleanup(issuer.Close)
			mux.HandleFunc("GET /.well-known/oauth-authorization-server", func(w http.ResponseWriter, _ *http.Request) {
				writeTestResponse(t, w, `{"issuer":"`+issuer.URL+`","authorization_endpoint":"`+issuer.URL+`/authorize","token_endpoint":"`+issuer.URL+`/token","response_types_supported":["code"],"token_endpoint_auth_methods_supported":["none"]`+tc.fields+`}`)
			})
			mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
				t.Errorf("unexpected provider request to %s", r.URL.Path)
				http.NotFound(w, r)
			})
			client, err := New(Config{Issuer: issuer.URL, ClientID: "native", Resource: "https://library.example/books", HTTPClient: issuer.Client()})
			if err != nil {
				t.Fatal(err)
			}
			_, err = client.Login(t.Context(), func(ctx context.Context, location string) error {
				if errors.Is(tc.want, ErrInvalidResponse) {
					t.Error("opened the browser with incompatible metadata")
					return errors.New("unexpected browser request")
				}
				authorize, err := url.Parse(location)
				if err != nil {
					return err
				}
				if q := authorize.Query(); q.Get("code_challenge_method") != "S256" || q.Get("code_challenge") == "" ||
					q.Get("response_type") != "code" || !strings.HasSuffix(q.Get("redirect_uri"), "/callback") {
					t.Error("incorrect authorization request")
				}
				return sendLoginCallback(ctx, location, url.Values{"error": {"access_denied"}}, http.StatusBadRequest)
			})
			if !errors.Is(err, tc.want) {
				t.Fatalf("Login returned %v, want %v", err, tc.want)
			}
		})
	}
}

func TestLoginResponseIssuerMetadata(t *testing.T) {
	for _, tc := range []struct {
		name, value string
		wantIssuer  bool
		invalid     bool
	}{
		{name: "omitted"},
		{name: "false", value: "false"},
		{name: "true", value: "true", wantIssuer: true},
		{name: "null", value: "null", invalid: true},
		{name: "string", value: `"true"`, invalid: true},
		{name: "number", value: "1", invalid: true},
		{name: "array", value: "[]", invalid: true},
		{name: "object", value: "{}", invalid: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			mux := http.NewServeMux()
			issuer := httptest.NewTLSServer(mux)
			t.Cleanup(issuer.Close)
			document := `{"issuer":"` + issuer.URL + `","authorization_endpoint":"` + issuer.URL + `/authorize","token_endpoint":"` + issuer.URL + `/token","response_types_supported":["code"],"token_endpoint_auth_methods_supported":["none"],"code_challenge_methods_supported":["S256"]`
			if tc.value != "" {
				document += `,"authorization_response_iss_parameter_supported":` + tc.value
			}
			document += "}"
			mux.HandleFunc("GET /.well-known/oauth-authorization-server", func(w http.ResponseWriter, _ *http.Request) {
				writeTestResponse(t, w, document)
			})
			mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
				t.Errorf("unexpected provider request to %s", r.URL.Path)
				http.NotFound(w, r)
			})
			client, err := New(Config{Issuer: issuer.URL, ClientID: "native", Resource: "https://library.example/books", HTTPClient: issuer.Client()})
			if err != nil {
				t.Fatal(err)
			}
			want := ErrAccessDenied
			if tc.invalid {
				want = ErrInvalidResponse
			}
			_, err = client.Login(t.Context(), func(ctx context.Context, location string) error {
				if tc.invalid {
					t.Error("opened the browser with invalid response issuer metadata")
					return errors.New("unexpected browser request")
				}
				values := url.Values{"error": {"access_denied"}}
				if tc.wantIssuer {
					values.Set("iss", issuer.URL)
				}
				return sendLoginCallback(ctx, location, values, http.StatusBadRequest)
			})
			if !errors.Is(err, want) {
				t.Fatalf("Login returned %v, want %v", err, want)
			}
		})
	}
}

func TestLoginPreservesAttemptAfterMalformedCallbackError(t *testing.T) {
	mux := http.NewServeMux()
	issuer := httptest.NewTLSServer(mux)
	t.Cleanup(issuer.Close)
	mux.HandleFunc("GET /.well-known/oauth-authorization-server", func(w http.ResponseWriter, _ *http.Request) {
		writeTestResponse(t, w, `{"issuer":"`+issuer.URL+`","authorization_endpoint":"`+issuer.URL+`/authorize","token_endpoint":"`+issuer.URL+`/token","response_types_supported":["code"],"token_endpoint_auth_methods_supported":["none"],"code_challenge_methods_supported":["S256"]}`)
	})
	var requests atomic.Int32
	mux.HandleFunc("POST /token", func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		if r.PostFormValue("code") != "code" {
			t.Error("token request did not carry the valid authorization code")
		}
		writeTestResponse(t, w, `{"access_token":"fresh","token_type":"Bearer"}`)
	})
	client, err := New(Config{Issuer: issuer.URL, ClientID: "native", Resource: "https://library.example/books", HTTPClient: issuer.Client()})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	creds, err := client.Login(ctx, func(ctx context.Context, location string) error {
		for _, malformed := range []url.Values{
			{"error": {"bad\x00code"}}, {"error": {"bad\u00e9code"}}, {"error": {"bad\"code"}}, {"error": {"bad\\code"}},
			{"error": {"access_denied"}, "error_description": {"bad\ndetail"}},
			{"error": {"access_denied"}, "error_uri": {"bad uri"}},
		} {
			if err := sendLoginCallback(ctx, location, malformed, http.StatusBadRequest); err != nil {
				return err
			}
		}
		if requests.Load() != 0 {
			return errors.New("malformed callback error reached the token endpoint")
		}
		return completeLoginCallback(ctx, location)
	})
	if err != nil || creds.AccessToken.Value() != "fresh" || requests.Load() != 1 {
		t.Fatalf("Login returned %v after %d token requests, want credentials from the valid callback", err, requests.Load())
	}
}

func TestLoginCancelsBrowserOpener(t *testing.T) {
	mux := http.NewServeMux()
	issuer := httptest.NewTLSServer(mux)
	t.Cleanup(issuer.Close)
	mux.HandleFunc("GET /.well-known/oauth-authorization-server", func(w http.ResponseWriter, _ *http.Request) {
		writeTestResponse(t, w, `{"response_types_supported":["code"],"issuer":"`+issuer.URL+`","authorization_endpoint":"`+issuer.URL+`/authorize","token_endpoint":"`+issuer.URL+`/token","grant_types_supported":["authorization_code"],"token_endpoint_auth_methods_supported":["none"],"code_challenge_methods_supported":["S256"]}`)
	})
	mux.HandleFunc("POST /token", func(w http.ResponseWriter, _ *http.Request) {
		writeTestResponse(t, w, `{"access_token":"fresh","token_type":"Bearer","expires_in":3600}`)
	})
	client, err := New(Config{Issuer: issuer.URL, ClientID: "native", Resource: "https://library.example/books", HTTPClient: issuer.Client()})
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name  string
		login error
	}{
		{"success", nil},
		{"canceled", context.Canceled},
		{"deadline", context.DeadlineExceeded},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), time.Second)
			defer cancel()
			done := make(chan error, 1)
			creds, err := client.Login(ctx, func(openerCtx context.Context, location string) error {
				switch {
				case tc.login == nil:
					if err := completeLoginCallback(t.Context(), location); err != nil {
						return err
					}
				case errors.Is(tc.login, context.Canceled):
					cancel()
				}
				<-openerCtx.Done()
				done <- openerCtx.Err()
				return openerCtx.Err()
			})
			if !errors.Is(err, tc.login) {
				t.Fatalf("login returned %v, want %v", err, tc.login)
			}
			if tc.login == nil && (creds.AccessToken.Value() != "fresh" || !creds.Expiry.After(time.Now())) {
				t.Fatal("login did not return credentials with an expiry")
			}
			want := context.Canceled
			if errors.Is(tc.login, context.DeadlineExceeded) {
				want = context.DeadlineExceeded
			}
			select {
			case err := <-done:
				if !errors.Is(err, want) {
					t.Fatalf("opener context returned %v, want %v", err, want)
				}
			case <-time.After(time.Second):
				t.Fatal("browser opener did not observe cancellation")
			}
		})
	}
}

type deadlineIssuer struct {
	waitPath string
	reached  bool
}

func (i *deadlineIssuer) RoundTrip(req *http.Request) (*http.Response, error) {
	if req.URL.Path == i.waitPath {
		i.reached = true
		<-req.Context().Done()
		return nil, req.Context().Err()
	}
	w := httptest.NewRecorder()
	w.Header().Set("Content-Type", "application/json")
	w.Body.WriteString(`{"issuer":"https://issuer.example","authorization_endpoint":"https://issuer.example/authorize","token_endpoint":"https://issuer.example/token","response_types_supported":["code"],"revocation_endpoint":"https://issuer.example/revoke","revocation_endpoint_auth_methods_supported":["none"],"token_endpoint_auth_methods_supported":["none"],"grant_types_supported":["authorization_code","refresh_token"],"code_challenge_methods_supported":["S256"]}`)
	return w.Result(), nil
}

func TestNativeCallerAndHTTPDeadlines(t *testing.T) {
	for _, op := range []struct{ name, path string }{
		{"login discovery", "/.well-known/oauth-authorization-server"}, {"login", "/token"},
		{"refresh", "/token"}, {"revoke", "/revoke"},
	} {
		for _, deadline := range []string{"caller", "HTTP"} {
			t.Run(op.name+"/"+deadline, func(t *testing.T) {
				t.Parallel()
				transport := &deadlineIssuer{waitPath: op.path}
				ctx := t.Context()
				timeout := 100 * time.Millisecond
				if deadline == "caller" {
					var cancel context.CancelFunc
					ctx, cancel = context.WithTimeout(ctx, time.Second)
					defer cancel()
					timeout = 5 * time.Second
				}
				c, err := New(Config{Issuer: "https://issuer.example", ClientID: "native", Resource: "https://catalog.example", HTTPClient: &http.Client{Transport: transport, Timeout: timeout}})
				if err != nil {
					t.Fatal(err)
				}
				old := Credentials{RefreshToken: zlynauth.NewSecret("fixture")}
				switch op.name {
				case "refresh":
					_, err = c.Refresh(ctx, old, RefreshOptions{})
				case "revoke":
					err = c.Revoke(ctx, old)
				default:
					_, err = c.Login(ctx, completeLoginCallback)
				}
				if !transport.reached || !errors.Is(err, context.DeadlineExceeded) || errors.Is(err, ErrIssuerUnavailable) != (deadline == "HTTP") {
					t.Fatalf("unexpected error for %s deadline: %v", deadline, err)
				}
				if deadline == "caller" && err != ctx.Err() { //nolint:errorlint // The caller gets the exact context error.
					t.Fatal("caller deadline was wrapped")
				}
			})
		}
	}
}

func completeLoginCallback(ctx context.Context, location string) error {
	return sendLoginCallback(ctx, location, url.Values{"code": {"code"}}, http.StatusOK)
}

func sendLoginCallback(ctx context.Context, location string, values url.Values, wantStatus int) error {
	authorize, err := url.Parse(location)
	if err != nil {
		return err
	}
	query := authorize.Query()
	callback, err := url.Parse(query.Get("redirect_uri"))
	if err != nil {
		return err
	}
	values.Set("state", query.Get("state"))
	callback.RawQuery = values.Encode()
	return checkCallbackStatus(ctx, callback.String(), wantStatus)
}

func checkCallbackStatus(ctx context.Context, target string, wantStatus int) (result error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
	if err != nil {
		return err
	}
	// #nosec G704 -- The test calls the loopback listener created by Login.
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return err
	}
	defer func() { result = errors.Join(result, resp.Body.Close()) }()
	if resp.StatusCode != wantStatus {
		return errors.New("unexpected login callback status")
	}
	return nil
}

func TestLoginUsesRegisteredCallbackPath(t *testing.T) {
	const clientID, resource = " reader ~ ", "urn:catalog:books"
	paths := []string{"/client/%61/", "/client/a/"}
	mux := http.NewServeMux()
	issuer := httptest.NewTLSServer(mux)
	t.Cleanup(issuer.Close)
	for i, path := range paths {
		tenant := []string{"/first", "/second"}[i]
		base := issuer.URL + tenant
		mux.HandleFunc("GET /.well-known/oauth-authorization-server"+tenant, func(w http.ResponseWriter, _ *http.Request) {
			writeTestResponse(t, w, `{"issuer":"`+base+`","authorization_endpoint":"`+base+`/authorize","token_endpoint":"`+base+`/token","response_types_supported":["code"],"token_endpoint_auth_methods_supported":["none"],"code_challenge_methods_supported":["S256"]}`)
		})
		var requests atomic.Int32
		var redirect atomic.Value
		mux.HandleFunc("POST "+tenant+"/token", func(w http.ResponseWriter, r *http.Request) {
			requests.Add(1)
			if r.PostFormValue("redirect_uri") != redirect.Load() || r.PostFormValue("code") != "right-path" ||
				r.PostFormValue("client_id") != clientID || r.PostFormValue("resource") != resource {
				t.Error("token exchange did not use the registered redirect URI, resource, client ID and code")
			}
			writeTestResponse(t, w, `{"access_token":"fresh","token_type":"Bearer"}`)
		})
		t.Run(tenant, func(t *testing.T) {
			client, err := New(Config{Issuer: base, ClientID: clientID, Resource: resource, CallbackPath: path, HTTPClient: issuer.Client()})
			if err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			creds, err := client.Login(ctx, func(ctx context.Context, location string) error {
				u, err := url.Parse(location)
				if err != nil {
					return err
				}
				q := u.Query()
				target, err := url.Parse(q.Get("redirect_uri"))
				if err != nil {
					return err
				}
				if target.EscapedPath() != path || q.Get("client_id") != clientID || q.Get("resource") != resource {
					return errors.New("authorization request changed the registered values")
				}
				redirect.Store(q.Get("redirect_uri"))
				invalid := url.Values{"state": {q.Get("state")}, "code": {"wrong-path"}}
				for _, wrongPath := range []string{paths[1-i], strings.TrimSuffix(path, "/")} {
					if err := checkCallbackStatus(ctx, "http://"+target.Host+wrongPath+"?"+invalid.Encode(), http.StatusNotFound); err != nil {
						return err
					}
				}
				if requests.Load() != 0 {
					return errors.New("wrong callback path reached the token endpoint")
				}
				return sendLoginCallback(ctx, location, url.Values{"code": {"right-path"}}, http.StatusOK)
			})
			if err != nil || creds.AccessToken.Value() != "fresh" || requests.Load() != 1 {
				t.Fatalf("Login returned %v after %d token requests", err, requests.Load())
			}
		})
	}
}

func TestLoopbackBindingOrder(t *testing.T) {
	for _, tc := range []struct {
		name                       string
		failIPv4, failIPv6, cancel bool
		want                       []string
	}{
		{"IPv4", false, false, false, []string{"tcp4 127.0.0.1:0"}},
		{"IPv6 fallback", true, false, false, []string{"tcp4 127.0.0.1:0", "tcp6 [::1]:0"}},
		{"both failed", true, true, false, []string{"tcp4 127.0.0.1:0", "tcp6 [::1]:0"}},
		{"canceled", true, false, true, []string{"tcp4 127.0.0.1:0"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			listener := &callbackListener{}
			var binds []string
			ln, err := listenLoopback(ctx, func(_ context.Context, network, address string) (net.Listener, error) {
				binds = append(binds, network+" "+address)
				if tc.cancel {
					cancel()
				}
				if network == "tcp4" && tc.failIPv4 || network == "tcp6" && tc.failIPv6 {
					return nil, errors.New("bind failed")
				}
				return listener, nil
			})
			if !slices.Equal(binds, tc.want) || (err != nil) != (tc.cancel || tc.failIPv6) || (ln == listener) != (err == nil) {
				t.Fatalf("loopback listener attempts %v, error %v", binds, err)
			}
		})
	}
}

func TestCancelClosesLoopback(t *testing.T) {
	client, err := New(Config{Issuer: "https://id.example", ClientID: "native", Resource: "https://library.example/books"})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	var callbackURL string
	_, err = client.authorize(ctx, loginMetadata{Authorization: "https://id.example/authorize"}, func(_ context.Context, location string) error {
		u, err := url.Parse(location)
		if err != nil {
			return err
		}
		callbackURL = u.Query().Get("redirect_uri")
		cancel()
		return nil
	})
	if !errors.Is(err, context.Canceled) || callbackURL == "" {
		t.Fatal("missing callback or lost cancellation")
	}
	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, callbackURL, nil)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := http.DefaultClient.Do(req)
	if err == nil {
		if closeErr := resp.Body.Close(); closeErr != nil {
			t.Fatal(closeErr)
		}
		t.Fatal("callback still listening")
	}
}

func TestCallbackListenerCapsActiveConnections(t *testing.T) {
	listener, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { closeTestConnection(t, listener) })
	if err := listener.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatal(err)
	}
	limited := callbackListener{Listener: listener, active: make(chan struct{}, maxCallbackConnections)}
	dial := func() net.Conn {
		peer, err := (&net.Dialer{Timeout: time.Second}).DialContext(t.Context(), "tcp4", listener.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { closeTestConnection(t, peer) })
		return peer
	}
	accepted := make([]net.Conn, maxCallbackConnections)
	for i := range accepted {
		dial()
		conn, err := limited.Accept()
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { closeTestConnection(t, conn) })
		accepted[i] = conn
	}
	type acceptResult struct {
		conn net.Conn
		err  error
	}
	next := make(chan acceptResult)
	go func() {
		conn, err := limited.Accept()
		select {
		case next <- acceptResult{conn, err}:
		case <-t.Context().Done():
			if conn != nil {
				closeTestConnection(t, conn)
			}
		}
	}()
	for range 3 {
		peer := dial()
		if err := peer.SetReadDeadline(time.Now().Add(time.Second)); err != nil {
			t.Fatal(err)
		}
		var b [1]byte
		_, err := peer.Read(b[:])
		var netErr net.Error
		if err == nil || (errors.As(err, &netErr) && netErr.Timeout()) {
			t.Fatal("overflow connection was not closed promptly")
		}
	}
	if err := accepted[0].Close(); err != nil {
		t.Fatal(err)
	}
	closeTestConnection(t, accepted[0])
	dial()
	result := <-next
	if result.err != nil {
		t.Fatal(result.err)
	}
	t.Cleanup(func() { closeTestConnection(t, result.conn) })
	if len(limited.active) != maxCallbackConnections {
		t.Fatal("closing a callback connection did not release exactly one slot")
	}
}

func closeTestConnection(t *testing.T, conn io.Closer) {
	t.Helper()
	if err := conn.Close(); err != nil && !errors.Is(err, net.ErrClosed) {
		t.Error(err)
	}
}

func writeTestResponse(t *testing.T, w http.ResponseWriter, body string) {
	t.Helper()
	w.Header().Set("Content-Type", "application/json")
	if _, err := io.WriteString(w, body); err != nil {
		t.Error(err)
	}
}
