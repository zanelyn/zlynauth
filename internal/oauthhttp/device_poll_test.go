package oauthhttp_test

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/http/httptrace"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/zanelyn/zlynauth/internal/oauthhttp"
)

func TestDevicePollHTTPTimeoutPhase(t *testing.T) {
	t.Run("dial", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			client := oauthhttp.Client(&http.Client{Transport: dialTimeoutTransport{}, Timeout: time.Second})
			req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, "https://issuer.example/token", nil)
			if err != nil {
				t.Fatal(err)
			}
			_, _, err = oauthhttp.DevicePollResponse(client, req)
			if !errors.Is(err, oauthhttp.ErrConnectTimeout) || !errors.Is(err, context.DeadlineExceeded) {
				t.Fatalf("client deadline during dialing: %v", err)
			}
		})
	})
	t.Run("response headers", func(t *testing.T) {
		received := make(chan struct{})
		server := httptest.NewTLSServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
			close(received)
			if _, err := io.Copy(io.Discard, r.Body); err != nil {
				t.Error(err)
				return
			}
			<-r.Context().Done()
		}))
		t.Cleanup(server.Close)
		configured := server.Client()
		transport, ok := configured.Transport.(*http.Transport)
		if !ok {
			t.Fatalf("test server transport has type %T", configured.Transport)
		}
		// The server's first read sends 100 Continue. The request body then
		// finishes writing and only then does the response header timer start.
		transport.ExpectContinueTimeout = time.Minute
		transport.ResponseHeaderTimeout = 20 * time.Millisecond
		client := oauthhttp.Client(configured)
		req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, server.URL, strings.NewReader("grant_type=device"))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Expect", "100-continue")
		_, _, err = oauthhttp.DevicePollResponse(client, req)
		select {
		case <-received:
		default:
			t.Fatal("request did not reach the issuer")
		}
		if errors.Is(err, oauthhttp.ErrConnectTimeout) || !errors.Is(err, context.DeadlineExceeded) || !errors.Is(err, oauthhttp.ErrUnavailable) {
			t.Fatalf("client deadline after sending the request: %v", err)
		}
	})
}

type dialTimeoutTransport struct{}

func (dialTimeoutTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	trace := httptrace.ContextClientTrace(req.Context())
	if trace != nil && trace.ConnectStart != nil {
		trace.ConnectStart("tcp", req.URL.Host)
	}
	<-req.Context().Done()
	return nil, req.Context().Err()
}
