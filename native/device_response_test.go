package native_test

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/zanelyn/zlynauth/native"
)

func TestDeviceAuthorizationResponse(t *testing.T) {
	const complete = "https://VERIFY.example:443/go?code=ABCD-1234"
	for _, tc := range []struct {
		name, from, to string
		display        bool
	}{
		{"relative", "https://verify.example/start", "/activate", false},
		{"http", "https://verify.example/start", "http://verify.example/start", false},
		{"userinfo", "https://verify.example/start", "https://test@verify.example/start", false},
		{"fragment", "/start", "/start#", false},
		{"backslash", "/start", `/start\\end`, false},
		{"encoded backslash", "/start", "/start%5cend", false},
		{"control", "/start", `/start\u0009end`, false},
		{"encoded control", "/start", "/start%7fend", false},
		{"malformed complete", complete, "bad", false},
		{"http complete", complete, strings.Replace(complete, "https", "http", 1), false},
		{"bad complete escape", complete, "https://verify.example?test=%", false},
		{"empty complete port", complete, "https://verify.example:", false},
		{"zero complete port", complete, "https://verify.example:0", false},
		{"bad complete port", complete, "https://verify.example:70000", false},
		{"null complete", `"` + complete + `"`, "null", false},
		{"cross host", complete, "https://elsewhere.example/code/ABCD-1234", true},
		{"cross port", complete, "https://verify.example:8443/code/ABCD-1234", true},
		{"omitted complete", `"verification_uri_complete":"` + complete + `",`, "", true},
		{"empty user code", `"user_code":"ABCD-1234"`, `"user_code":""`, false},
		{"newline in user code", `"user_code":"ABCD-1234"`, `"user_code":"ABCD\n1234"`, false},
		{"escape in user code", `"user_code":"ABCD-1234"`, `"user_code":"ABCD\u001b1234"`, false},
		{"DEL in user code", `"user_code":"ABCD-1234"`, `"user_code":"ABCD\u007f1234"`, false},
		{"invalid UTF-8 in user code", `"user_code":"ABCD-1234"`, "\"user_code\":\"ABCD\xff1234\"", false},
		{"empty device code", devicePrivate, "", false},
		{"same device and user code", devicePrivate, "ABCD-1234", false},
		{"null user code", `"ABCD-1234"`, "null", false},
		{"empty URL", "https://verify.example/start", "", false},
		{"null expiry", "120", "null", false},
		{"missing expiry", `,"expires_in":120`, "", false},
		{"zero expiry", "120", "0", false},
		{"fraction", "120", "1.0", false},
		{"exponential seconds", "120", "1e2", false},
		{"string seconds", "120", `"120"`, false},
		{"duration overflow", "120", "9223372037", false},
		{"interval overflow", "120", `120,"interval":9223372037`, false},
		{"zero interval", "120", `120,"interval":0`, false},
		{"negative interval", "120", `120,"interval":-1`, false},
		{"duplicate key", "120", `120,"expires_in":121`, false},
		{"mixed error", "120", `120,"error":"slow_down"`, false},
		{"mixed error detail", "120", `120,"error_description":null`, false},
		{"wrong shape", devicePrompt, "[]", false},
		{"malformed", devicePrompt, devicePrompt + "private-fixture", false},
		{"oversized", devicePrompt, devicePrompt + strings.Repeat(" ", 1<<20), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			prompt := strings.Replace(devicePrompt, tc.from, tc.to, 1)
			client := deviceClient(t, nil, func(r *http.Request) (*http.Response, error) {
				switch r.URL.Path {
				case deviceMetadata:
					return deviceReply(200, deviceDocument)
				case "/device":
					return deviceReply(200, prompt)
				default:
					t.Fatal("unexpected device poll")
					return nil, nil
				}
			})
			displays := 0
			_, err := client.LoginDevice(t.Context(), func(_ context.Context, d native.DeviceAuthorization) error {
				displays++
				if d.VerificationURI.Value() != "https://verify.example/start" || !d.VerificationURIComplete.IsZero() || d.UserCode.Value() != "ABCD-1234" {
					t.Error("expected unchanged base URI and user code, with no shortcut")
				}
				return errors.New("private-display-error")
			})
			if tc.display {
				if displays != 1 || err == nil || strings.Contains(err.Error(), "private") {
					t.Fatalf("unexpected display result: %v", err)
				}
			} else if displays != 0 || !errors.Is(err, native.ErrInvalidResponse) {
				t.Fatalf("malformed response: displays %d error %v", displays, err)
			}
		})
	}
}

func TestDeviceVerificationOrigin(t *testing.T) {
	for _, tc := range []struct {
		name, baseHost, completeHost string
		sameOrigin                   bool
	}{
		{"ASCII case and default port", "verify.example", "VERIFY.example:443", true},
		{"zero-padded default port", "verify.example", "verify.example:00443", true},
		{"IPv6 and default port", "[::1]", "[::1]:443", true},
		{"IPv6 and zero-padded port", "[::1]:8443", "[::1]:08443", true},
		{"identical international host", "σ.example:443", "σ.example", true},
		{"distinct international hosts", "σ.example", "ς.example", false},
		{"mixed ASCII and international host", "k.example", "K.example", false},
		{"different port", "verify.example:8443", "verify.example", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				base := "https://" + tc.baseHost + "/start"
				complete := "https://" + tc.completeHost + "/go?code=ABCD-1234"
				prompt := strings.NewReplacer("verify.example", tc.baseHost, "VERIFY.example:443", tc.completeHost).Replace(devicePrompt)
				client := deviceClient(t, nil, func(r *http.Request) (*http.Response, error) {
					switch r.URL.Path {
					case deviceMetadata:
						return deviceReply(200, deviceDocument)
					case "/device":
						return deviceReply(200, prompt)
					case "/token":
						return deviceReply(200, deviceTokens)
					default:
						t.Fatalf("unexpected endpoint %s", r.URL.Path)
						return nil, nil
					}
				})
				want := ""
				if tc.sameOrigin {
					want = complete
				}
				var displayed bool
				_, err := client.LoginDevice(t.Context(), func(_ context.Context, d native.DeviceAuthorization) error {
					displayed = true
					if d.VerificationURI.Value() != base || d.UserCode.Value() != "ABCD-1234" || d.VerificationURIComplete.Value() != want {
						t.Error("incorrect verification instructions")
					}
					return nil
				})
				if err != nil || !displayed {
					t.Fatalf("displayed = %t, login error = %v", displayed, err)
				}
			})
		})
	}
}

// The token response has been read successfully when Close observes the device deadline.
type deviceBodyClosingAtDeadline struct {
	io.ReadCloser
	done <-chan struct{}
}

func (b deviceBodyClosingAtDeadline) Close() error {
	<-b.done
	return b.ReadCloser.Close()
}

func TestDeviceSuccessAtDeadline(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		client := deviceClient(t, nil, func(r *http.Request) (*http.Response, error) {
			switch r.URL.Path {
			case deviceMetadata:
				return deviceReply(200, deviceDocument)
			case "/device":
				return deviceReply(200, strings.Replace(devicePrompt, "120", "6", 1))
			case "/token":
				resp, err := deviceReply(200, deviceTokens)
				resp.Body = deviceBodyClosingAtDeadline{resp.Body, r.Context().Done()}
				return resp, err
			default:
				t.Fatalf("unexpected endpoint %s", r.URL.Path)
				return nil, nil
			}
		})
		var expires time.Time
		creds, err := client.LoginDevice(t.Context(), func(_ context.Context, d native.DeviceAuthorization) error {
			expires = d.ExpiresAt
			return nil
		})
		if !time.Now().Equal(expires) || err != nil || creds.AccessToken.Value() != "fresh-access" || creds.RefreshToken.Value() != "refresh-1" {
			t.Fatalf("issued credentials missing at the device deadline: %v", err)
		}
	})
}

func TestDeviceDeadlinesAndCancellation(t *testing.T) {
	for _, tc := range []struct {
		name, expiry, interval string
		duration               time.Duration
		wantPolls              int
		want                   error
	}{
		{"first poll at expiry", "5", "5", 0, 0, native.ErrDeviceCodeExpired},
		{"first poll beyond expiry", "5", "6", 0, 0, native.ErrDeviceCodeExpired},
		{"issuer response after expiry", "5", "1", 6 * time.Second, 0, native.ErrDeviceCodeExpired},
		{"expiry during display", "4", "1", 4 * time.Second, 0, native.ErrDeviceCodeExpired},
		{"caller deadline during display", "10", "1", 3 * time.Second, 0, context.DeadlineExceeded},
		{"cancel display", "10", "1", 0, 0, context.Canceled},
		{"cancel wait", "10", "5", 2 * time.Second, 0, context.Canceled},
		{"expiry during poll", "5", "2", 5 * time.Second, 1, native.ErrDeviceCodeExpired},
		{"caller cancels poll", "30", "2", 2 * time.Second, 1, context.Canceled},
		{"HTTP timeout during poll", "30", "2", 12 * time.Second, 1, native.ErrIssuerUnavailable},
		{"network failure", "30", "2", 2 * time.Second, 1, native.ErrIssuerUnavailable},
		{"slow down beyond expiry", "9", "2", 2 * time.Second, 1, native.ErrDeviceCodeExpired},
		{"max interval", "9223372036", "9223372036", 0, 0, native.ErrDeviceCodeExpired},
		{"double interval overflow", "9223372036", "5000000000", 5000000000 * time.Second, 1, native.ErrDeviceCodeExpired},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				if tc.name == "caller deadline during display" {
					var stop context.CancelFunc
					ctx, stop = context.WithTimeout(ctx, tc.duration)
					defer stop()
				}
				polls := 0
				client := deviceClient(t, nil, func(r *http.Request) (*http.Response, error) {
					switch r.URL.Path {
					case deviceMetadata:
						return deviceReply(200, deviceDocument)
					case "/device":
						if tc.name == "issuer response after expiry" {
							time.Sleep(tc.duration)
						}
						return deviceReply(200, strings.Replace(devicePrompt, "120", tc.expiry+`,"interval":`+tc.interval, 1))
					case "/token":
						polls++
						switch tc.name {
						case "caller cancels poll":
							cancel()
							return deviceReply(200, deviceTokens)
						case "HTTP timeout during poll", "expiry during poll":
							<-r.Context().Done()
							return nil, r.Context().Err()
						case "network failure":
							return nil, errors.New("private-provider-detail")
						case "double interval overflow":
							return nil, &net.OpError{Op: "dial", Err: context.DeadlineExceeded}
						default:
							return deviceReply(400, `{"error":"slow_down"}`)
						}
					default:
						t.Fatal("unexpected endpoint")
						return nil, nil
					}
				})
				start := time.Now()
				creds, err := client.LoginDevice(ctx, func(dctx context.Context, _ native.DeviceAuthorization) error {
					switch tc.name {
					case "issuer response after expiry":
						t.Error("displayed expired device code")
					case "cancel display":
						cancel()
						<-dctx.Done()
						return errors.New("private display failure")
					case "caller deadline during display", "expiry during display":
						<-dctx.Done()
						return dctx.Err()
					case "cancel wait":
						time.AfterFunc(tc.duration, cancel)
					}
					return nil
				})
				if !errors.Is(err, tc.want) || polls != tc.wantPolls || time.Since(start) != tc.duration ||
					!creds.AccessToken.IsZero() || strings.Contains(err.Error(), "private") {
					t.Fatalf("got %v after %v and %d polls", err, time.Since(start), polls)
				}
			})
		})
	}
}
