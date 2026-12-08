package native_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"reflect"
	"slices"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/zanelyn/zlynauth/native"
)

const (
	deviceIssuer   = "https://issuer.example/tenant"
	deviceMetadata = "/.well-known/oauth-authorization-server/tenant"
	deviceType     = "urn:ietf:params:oauth:grant-type:device_code"
	deviceResource = "https://catalog.example/books"
	devicePrivate  = "private-device-fixture"
	deviceDocument = `{"issuer":"` + deviceIssuer + `","require_signed_request_object":true,"device_authorization_endpoint":"https://issuer.example/device?tenant=1","token_endpoint":"https://issuer.example/token?tenant=1","revocation_endpoint":"https://issuer.example/revoke","revocation_endpoint_auth_methods_supported":["none"],"grant_types_supported":["` + deviceType + `","refresh_token"],"token_endpoint_auth_methods_supported":["none"]}`
	devicePrompt   = `{"device_code":"` + devicePrivate + `","user_code":"ABCD-1234","verification_uri":"https://verify.example/start","verification_uri_complete":"https://VERIFY.example:443/go?code=ABCD-1234","expires_in":120}`
	deviceTokens   = `{"access_token":"fresh-access","token_type":"Bearer","refresh_token":"refresh-1","expires_in":30}`
)

type deviceTransport func(*http.Request) (*http.Response, error)

func (f deviceTransport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func deviceReply(status int, body string) (*http.Response, error) {
	return &http.Response{StatusCode: status, Header: http.Header{"Content-Type": {"application/json"}}, Body: io.NopCloser(strings.NewReader(body))}, nil
}

func deviceClient(t *testing.T, scopes []string, f deviceTransport) *native.Client {
	t.Helper()
	c, err := native.New(native.Config{Issuer: deviceIssuer, ClientID: "reader", Resource: deviceResource, Scopes: scopes, HTTPClient: &http.Client{Transport: f}})
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestDeviceLoginThroughRefreshAndRevoke(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		start := time.Now()
		var polls []time.Duration
		var paths []string
		scopes := []string{"books:read", "offline_access"}
		client := deviceClient(t, scopes, func(r *http.Request) (*http.Response, error) {
			paths = append(paths, r.URL.Path)
			if strings.Contains(r.URL.String(), devicePrivate) || r.Header.Get("Authorization") != "" {
				t.Fatal("unexpected credentials in URL or headers")
			}
			if r.URL.Path == deviceMetadata {
				if r.Method != http.MethodGet {
					t.Fatal("unexpected discovery method")
				}
				return deviceReply(200, deviceDocument)
			}
			if r.Method != http.MethodPost || r.Header.Get("Content-Type") != "application/x-www-form-urlencoded" || r.ParseForm() != nil {
				t.Fatal("unexpected grant request encoding")
			}
			want := url.Values{"client_id": {"reader"}, "resource": {deviceResource}}
			status, body := http.StatusOK, ""
			switch r.URL.Path {
			case "/device":
				want.Set("scope", strings.Join(scopes, " "))
				body = strings.Replace(devicePrompt, "120", "240", 1)
			case "/token":
				if r.PostForm.Get("grant_type") == "refresh_token" {
					want.Set("grant_type", "refresh_token")
					want.Set("refresh_token", "refresh-1")
					want.Set("scope", strings.Join(scopes, " "))
					time.Sleep(3 * time.Second)
					body = `{"access_token":"new-access","token_type":"Bearer","scope":"books:read","expires_in":1}`
					break
				}
				want.Set("grant_type", deviceType)
				want.Set("device_code", devicePrivate)
				polls = append(polls, time.Since(start))
				switch len(polls) {
				case 1, 4:
					status, body = 400, `{"error":"authorization_pending"}`
				case 2, 3:
					status, body = 400, `{"error":"slow_down"}`
				case 5, 6:
					return nil, &net.OpError{Op: "dial", Net: "tcp", Err: context.DeadlineExceeded}
				case 7:
					time.Sleep(3 * time.Second)
					body = deviceTokens
				default:
					t.Fatal("unexpected device poll")
				}
			case "/revoke":
				want = url.Values{"client_id": {"reader"}, "token": {"refresh-1"}, "token_type_hint": {"refresh_token"}}
			default:
				t.Fatal("unexpected endpoint")
			}
			if !reflect.DeepEqual(r.PostForm, want) || r.URL.Path != "/revoke" && r.URL.RawQuery != "tenant=1" {
				t.Fatal("request did not preserve the fixed query and exact form")
			}
			return deviceReply(status, body)
		})
		var displayed int
		creds, err := client.LoginDevice(t.Context(), func(_ context.Context, d native.DeviceAuthorization) error {
			displayed++
			if d.VerificationURI.Value() != "https://verify.example/start" || d.UserCode.Value() != "ABCD-1234" ||
				d.VerificationURIComplete.Value() != "https://VERIFY.example:443/go?code=ABCD-1234" || d.ExpiresAt.Sub(start) != 240*time.Second {
				t.Error("incorrect display instructions or expiry")
			}
			encoded, err := json.Marshal(d)
			if err != nil {
				t.Error(err)
			}
			var fields map[string]json.RawMessage
			if err := json.Unmarshal(encoded, &fields); err != nil || len(fields) != 1 || fields["ExpiresAt"] == nil {
				t.Error("unexpected public JSON fields")
			}
			var logs strings.Builder
			slog.New(slog.NewJSONHandler(&logs, nil)).Info("prompt", "instructions", d)
			for _, secret := range []string{d.UserCode.Value(), d.VerificationURIComplete.Value(), devicePrivate} {
				if strings.Contains(fmt.Sprintf("%s %+v %#v %s %s", d, d, d, encoded, logs.String()), secret) {
					t.Error("authorization instructions leaked in diagnostics")
				}
			}
			return nil
		})
		wantPolls := []time.Duration{5, 10, 20, 35, 50, 80, 140}
		for i := range wantPolls {
			wantPolls[i] *= time.Second
		}
		if err != nil || displayed != 1 || !slices.Equal(polls, wantPolls) || !slices.Equal(creds.Scopes, scopes) ||
			creds.AccessToken.Value() != "fresh-access" || creds.RefreshToken.Value() != "refresh-1" || time.Until(creds.Expiry) != 27*time.Second {
			t.Fatalf("unexpected login result: polls %v displays %d err %v", polls, displayed, err)
		}
		fresh, err := client.Refresh(t.Context(), creds, native.RefreshOptions{})
		if err != nil || fresh.AccessToken.Value() != "new-access" || fresh.RefreshToken.Value() != "refresh-1" ||
			time.Until(fresh.Expiry) != -2*time.Second || !slices.Equal(fresh.Scopes, []string{"books:read"}) {
			t.Fatalf("unexpected refreshed grant: %v", err)
		}
		if err := client.Revoke(t.Context(), fresh); err != nil {
			t.Fatal(err)
		}
		if paths[0] != deviceMetadata || !slices.Equal(paths[len(paths)-4:], []string{deviceMetadata, "/token", deviceMetadata, "/revoke"}) {
			t.Fatal("unexpected discovery sequence")
		}
	})
}

func TestDeviceFirstPollCountsDisplayTime(t *testing.T) {
	for _, displayTime := range []time.Duration{2 * time.Second, 7 * time.Second} {
		t.Run(displayTime.String(), func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				start := time.Now()
				var polls []time.Duration
				client := deviceClient(t, nil, func(r *http.Request) (*http.Response, error) {
					switch r.URL.Path {
					case deviceMetadata:
						return deviceReply(200, deviceDocument)
					case "/device":
						time.Sleep(3 * time.Second)
						return deviceReply(200, devicePrompt)
					case "/token":
						polls = append(polls, time.Since(start))
						if len(polls) == 1 {
							time.Sleep(time.Second)
							return deviceReply(400, `{"error":"authorization_pending"}`)
						}
						return deviceReply(200, deviceTokens)
					default:
						return nil, errors.New("unexpected endpoint")
					}
				})
				creds, err := client.LoginDevice(t.Context(), func(context.Context, native.DeviceAuthorization) error {
					time.Sleep(displayTime)
					return nil
				})
				first := 3*time.Second + max(displayTime, 5*time.Second)
				if err != nil || creds.AccessToken.Value() != "fresh-access" || !slices.Equal(polls, []time.Duration{first, first + 6*time.Second}) {
					t.Fatalf("polls %v, error %v", polls, err)
				}
			})
		})
	}
}

func TestDeviceLoginAcceptsOverlappingIssuerValues(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const (
			verify   = "https://verify.example/v%31/start"
			userCode = "  ÅBCD-1234  "
		)
		complete := "https://VERIFY.example:443/go?code=" + url.QueryEscape(userCode)
		prompt := strings.NewReplacer(devicePrivate, "1", "https://verify.example/start", verify,
			`"ABCD-1234"`, `"`+userCode+`"`, "https://VERIFY.example:443/go?code=ABCD-1234", complete).Replace(devicePrompt)
		client := deviceClient(t, []string{"catalog:v1"}, func(r *http.Request) (*http.Response, error) {
			switch r.URL.Path {
			case deviceMetadata:
				return deviceReply(200, deviceDocument)
			case "/device":
				return deviceReply(200, prompt)
			case "/token":
				if r.Method != http.MethodPost || r.URL.RawQuery != "tenant=1" || r.PostFormValue("device_code") != "1" {
					t.Error("poll changed the advertised query or omitted the device code from its form")
				}
				return deviceReply(200, `{"access_token":"access-1","token_type":"Bearer","refresh_token":"refresh-1","scope":"catalog:v1"}`)
			default:
				t.Fatal("unexpected endpoint")
				return nil, nil
			}
		})
		displays := 0
		creds, err := client.LoginDevice(t.Context(), func(_ context.Context, d native.DeviceAuthorization) error {
			displays++
			if d.VerificationURI.Value() != verify || d.UserCode.Value() != userCode || d.VerificationURIComplete.Value() != complete {
				t.Error("display instructions differed from the issuer's fields")
			}
			return nil
		})
		if err != nil || displays != 1 || creds.AccessToken.Value() != "access-1" || creds.RefreshToken.Value() != "refresh-1" ||
			!slices.Equal(creds.Scopes, []string{"catalog:v1"}) {
			t.Fatalf("device login with overlapping values: displays %d, err %v", displays, err)
		}
	})
}

func TestDeviceGrantRedirects(t *testing.T) {
	for _, redirect := range []string{"/device", "/token"} {
		t.Run(redirect, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				count := 0
				client := deviceClient(t, nil, func(r *http.Request) (*http.Response, error) {
					if r.URL.Path == redirect {
						count++
						return &http.Response{
							StatusCode: http.StatusTemporaryRedirect,
							Header:     http.Header{"Location": {"https://other.example/unexpected"}},
							Body:       http.NoBody,
						}, nil
					}
					switch r.URL.Path {
					case deviceMetadata:
						return deviceReply(200, deviceDocument)
					case "/device":
						return deviceReply(200, devicePrompt)
					default:
						t.Fatal("followed redirect with grant form")
						return nil, nil
					}
				})
				_, err := client.LoginDevice(t.Context(), func(context.Context, native.DeviceAuthorization) error { return nil })
				if !errors.Is(err, native.ErrInvalidResponse) || count != 1 {
					t.Fatalf("unexpected redirect result: %v", err)
				}
			})
		})
	}
}

func TestDevicePromptWithUserCodeInBaseURI(t *testing.T) {
	const location = "https://verify.example/show?pair=ABCD-1234"
	client := deviceClient(t, nil, func(r *http.Request) (*http.Response, error) {
		switch r.URL.Path {
		case deviceMetadata:
			return deviceReply(200, deviceDocument)
		case "/device":
			return deviceReply(200, strings.Replace(devicePrompt, "https://verify.example/start", location, 1))
		default:
			t.Fatal("polled after display failed")
			return nil, nil
		}
	})
	var displayed bool
	_, err := client.LoginDevice(t.Context(), func(_ context.Context, d native.DeviceAuthorization) error {
		displayed = true
		encoded, err := json.Marshal(d)
		// fmt may bypass formatting methods when reflecting into an unexported field.
		wrapped := struct{ prompt native.DeviceAuthorization }{d}
		diagnostic := fmt.Sprintf("%s %+v %#v %s", d.VerificationURI, wrapped, wrapped, encoded)
		if err != nil || d.VerificationURI.Value() != location || strings.Contains(diagnostic, "ABCD-1234") {
			t.Error("base URI could not be displayed safely")
		}
		return errors.New("private-display-error")
	})
	if !displayed || err == nil || strings.Contains(err.Error(), "private") {
		t.Fatalf("unexpected display failure: %v", err)
	}
}

func TestDeviceDiscoveryRequirements(t *testing.T) {
	for _, tc := range []struct {
		name, from, to string
		want           error
	}{
		{"missing grant", deviceType, "authorization_code", native.ErrDeviceAuthorizationUnavailable},
		{"missing grant list", "grant_types_supported", "other_grants", native.ErrDeviceAuthorizationUnavailable},
		{"missing device endpoint", "device_authorization_endpoint", "unknown_endpoint", native.ErrDeviceAuthorizationUnavailable},
		{"confidential client", `"token_endpoint_auth_methods_supported":["none"]`, `"token_endpoint_auth_methods_supported":["client_secret_basic"]`, native.ErrDeviceAuthorizationUnavailable},
		{"missing auth methods", "token_endpoint_auth_methods_supported", "other_auth_methods", native.ErrDeviceAuthorizationUnavailable},
		{"wrong issuer", `"issuer":"` + deviceIssuer, `"issuer":"` + deviceIssuer + "/", native.ErrInvalidResponse},
		{"unsafe device endpoint", "https://issuer.example/device", "http://issuer.example/device", native.ErrInvalidResponse},
		{"missing token endpoint", "token_endpoint\"", "other_endpoint\"", native.ErrInvalidResponse},
		{"null device endpoint", `"https://issuer.example/device?tenant=1"`, "null", native.ErrInvalidResponse},
		{"fixed scope", "device?tenant=1", "device?%73cope=", native.ErrInvalidResponse},
		{"fixed resource", "device?tenant=1", "device?resource=", native.ErrInvalidResponse},
		{"fixed client", "device?tenant=1", "device?client_id=", native.ErrInvalidResponse},
		{"fixed device code", "token?tenant=1", "token?%64evice_code=", native.ErrInvalidResponse},
	} {
		t.Run(tc.name, func(t *testing.T) {
			client := deviceClient(t, nil, func(r *http.Request) (*http.Response, error) {
				if r.URL.Path != deviceMetadata {
					t.Fatal("contacted unexpected endpoint")
				}
				return deviceReply(200, strings.Replace(deviceDocument, tc.from, tc.to, 1))
			})
			_, err := client.LoginDevice(t.Context(), func(context.Context, native.DeviceAuthorization) error {
				t.Error("unexpected display")
				return nil
			})
			if !errors.Is(err, tc.want) {
				t.Fatalf("got %v, want %v", err, tc.want)
			}
		})
	}
}

func TestDevicePollingTerminalResponses(t *testing.T) {
	for _, tc := range []struct {
		name   string
		status int
		body   string
		want   error
	}{
		{"ok", 200, deviceTokens, nil},
		{"denied", 400, `{"error":"access_denied","error_description":"` + devicePrivate + `"}`, native.ErrAccessDenied},
		{"invalid scope", 400, `{"error":"invalid_scope"}`, native.ErrInvalidScope},
		{"expired", 400, `{"error":"expired_token"}`, native.ErrDeviceCodeExpired},
		{"invalid", 400, `{"error":"invalid_grant"}`, native.ErrInvalidGrant},
		{"unknown", 400, `{"error":"private-fixture"}`, native.ErrInvalidResponse},
		{"busy", 400, `{"error":"temporarily_unavailable"}`, native.ErrIssuerUnavailable},
		{"http outage", 503, `{"error":"authorization_pending"}`, native.ErrIssuerUnavailable},
		{"unauthorized pending", 401, `{"error":"authorization_pending"}`, native.ErrInvalidResponse},
		{"redirect", 307, "", native.ErrInvalidResponse},
		{"mixed token", 400, `{"error":"slow_down","access_token":null}`, native.ErrInvalidResponse},
		{"mixed user code", 400, `{"error":"slow_down","user_code":null}`, native.ErrInvalidResponse},
		{"mixed success", 200, strings.Replace(deviceTokens, "{", `{"error_uri":"private-fixture",`, 1), native.ErrInvalidResponse},
		{"duplicate", 400, `{"error":"slow_down","error":"authorization_pending"}`, native.ErrInvalidResponse},
		{"wrong bearer", 200, strings.Replace(deviceTokens, "Bearer", "mac", 1), native.ErrInvalidResponse},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				start := time.Now()
				var polls int
				client := deviceClient(t, nil, func(r *http.Request) (*http.Response, error) {
					switch r.URL.Path {
					case deviceMetadata:
						return deviceReply(200, deviceDocument)
					case "/device":
						if r.PostFormValue("scope") != "" || r.PostForm.Has("scope") {
							t.Fatal("empty scopes should be omitted")
						}
						return deviceReply(200, strings.Replace(devicePrompt, "{", `{"interval":1,`, 1))
					case "/token":
						polls++
						return deviceReply(tc.status, tc.body)
					default:
						t.Fatal("unexpected request")
						return nil, nil
					}
				})
				creds, err := client.LoginDevice(t.Context(), func(context.Context, native.DeviceAuthorization) error { return nil })
				if !errors.Is(err, tc.want) || polls != 1 || time.Since(start) != time.Second || creds.Scopes != nil || strings.Contains(fmt.Sprint(err), "private") {
					t.Fatalf("unexpected result after %d polls: %v", polls, err)
				}
				if errors.Is(err, native.ErrDeviceCodeExpired) && !errors.Is(err, native.ErrInvalidGrant) {
					t.Fatal("device expiry lost invalid grant category")
				}
			})
		})
	}
}
