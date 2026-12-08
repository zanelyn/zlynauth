package native

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode"

	"golang.org/x/oauth2"

	"github.com/zanelyn/zlynauth/internal/oauthhttp"
)

type loginMetadata struct {
	tokenMetadata
	Authorization         string                     `json:"authorization_endpoint"`
	RequiresPAR           oauthhttp.AdvertisedBool   `json:"require_pushed_authorization_requests"`
	RequiresSignedRequest oauthhttp.AdvertisedBool   `json:"require_signed_request_object"`
	ResponseIssuer        oauthhttp.AdvertisedBool   `json:"authorization_response_iss_parameter_supported"`
	PKCE                  oauthhttp.AdvertisedValues `json:"code_challenge_methods_supported"`
	ResponseTypes         oauthhttp.AdvertisedValues `json:"response_types_supported"`
	ResponseModes         oauthhttp.AdvertisedValues `json:"response_modes_supported"`
}

// Login starts an ephemeral loopback listener and calls open with the authorization URL.
// It binds 127.0.0.1 first and tries [::1] if IPv4 binding fails while the context is active.
// Register the configured callback path for both IP literals to support either address.
// The issuer must advertise S256 and public token endpoint authentication (none).
// Login rejects issuers that require pushed authorization or signed request objects.
// Malformed callbacks or callbacks with an invalid state, path or response issuer leave the attempt open.
// The application can launch a system browser or display the URL locally. Login calls open
// concurrently and cancels its context when the attempt ends. Login does not wait for an
// opener that is still running when it returns. A blocking opener must observe its context
// to stop its own work. The attempt ends on cancellation or after five minutes.
func (c *Client) Login(ctx context.Context, open func(context.Context, string) error) (Credentials, error) {
	if open == nil {
		return Credentials{}, errors.New("browser opener required")
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Minute)
	defer cancel()
	m, err := discoverMetadata[loginMetadata](ctx, c)
	if err != nil {
		return Credentials{}, err
	}
	if bool(m.RequiresPAR) || bool(m.RequiresSignedRequest) ||
		!m.canExchange("authorization_code") || !oauthhttp.ValidAuthorizationEndpoint(m.Authorization, "resource") ||
		!slices.Contains(m.ResponseTypes, "code") || !oauthhttp.SupportsResponseMode(m.ResponseModes, "query") || !slices.Contains(m.PKCE, "S256") {
		return Credentials{}, ErrInvalidResponse
	}
	form, err := c.authorize(ctx, m, open)
	if err != nil {
		return Credentials{}, err
	}
	return c.exchange(ctx, m.Token, form, c.config.Scopes)
}

type callback struct {
	code string
	err  error
}

const maxCallbackConnections = 16

type callbackListener struct {
	net.Listener
	active chan struct{}
}

func (l callbackListener) Accept() (net.Conn, error) {
	for {
		conn, err := l.Listener.Accept()
		if err != nil {
			return nil, err
		}
		select {
		case l.active <- struct{}{}:
			return &callbackConn{Conn: conn, active: l.active}, nil
		default:
			_ = conn.Close() //nolint:errcheck // Discard the excess connection and keep serving.
		}
	}
}

type callbackConn struct {
	net.Conn
	active  chan struct{}
	release sync.Once
}

func (c *callbackConn) Close() error {
	err := c.Conn.Close()
	c.release.Do(func() { <-c.active })
	return err
}

func validCallbackPath(path string) bool {
	if !strings.HasPrefix(path, "/") || strings.HasPrefix(path, "//") || strings.ContainsAny(path, "?#[]") {
		return false
	}
	u, err := url.ParseRequestURI(path)
	if err != nil || u.EscapedPath() != path {
		return false
	}
	for raw := range strings.SplitSeq(path, "/") {
		segment, err := url.PathUnescape(raw)
		if err != nil || segment == "." || segment == ".." || strings.ContainsAny(segment, "/\\") ||
			strings.ContainsFunc(segment, unicode.IsSpace) || strings.ContainsFunc(segment, unicode.IsControl) {
			return false
		}
	}
	return true
}

func listenLoopback(ctx context.Context, listen func(context.Context, string, string) (net.Listener, error)) (net.Listener, error) {
	ln, err := listen(ctx, "tcp4", "127.0.0.1:0")
	if err != nil && ctx.Err() == nil {
		return listen(ctx, "tcp6", "[::1]:0")
	}
	return ln, err
}

func (c *Client) authorize(ctx context.Context, m loginMetadata, open func(context.Context, string) error) (_ url.Values, result error) {
	ln, err := listenLoopback(ctx, (&net.ListenConfig{}).Listen)
	if err != nil {
		return nil, oauthhttp.SafeError(ctx, err, errors.New("start loopback OAuth callback"))
	}
	host := ln.Addr().String()
	oauth := oauth2.Config{
		ClientID: c.config.ClientID, Endpoint: oauth2.Endpoint{AuthURL: m.Authorization},
		Scopes: c.config.Scopes, RedirectURL: "http://" + host + c.config.CallbackPath,
	}
	verifier, state := oauth2.GenerateVerifier(), rand.Text()
	replies := make(chan callback, 1)
	srv := &http.Server{
		Addr:              host,
		Handler:           callbackHandler(host, c.config.CallbackPath, state, m.Issuer, bool(m.ResponseIssuer), replies),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    1 << 16,
	}
	srv.ErrorLog = log.New(io.Discard, "", 0)
	serveErr := make(chan error, 1)
	go func() {
		serveErr <- srv.Serve(callbackListener{Listener: ln, active: make(chan struct{}, maxCallbackConnections)})
	}()
	defer func() {
		drain, done := context.WithTimeout(context.WithoutCancel(ctx), time.Second)
		defer done()
		if err := srv.Shutdown(drain); err != nil {
			// Shutdown has already closed the listener. Bound the lifetime of any incomplete request.
			if closeErr := srv.Close(); closeErr != nil {
				result = errors.Join(result, errors.New("close callback connections"))
			}
		}
	}()
	authURL := oauth.AuthCodeURL(state, oauth2.S256ChallengeOption(verifier), oauth2.SetAuthURLParam("resource", c.config.Resource))
	// Some desktop launchers remain attached until the browser window closes.
	opened := make(chan error, 1)
	go func() { opened <- open(ctx, authURL) }()
	for {
		select {
		case err := <-opened:
			if err != nil {
				return nil, oauthhttp.SafeError(ctx, err, errors.New("open authorization URL in the browser"))
			}
		case <-ctx.Done():
			return nil, ctx.Err()
		case err := <-serveErr:
			return nil, oauthhttp.SafeError(ctx, err, errors.New("serve loopback OAuth callback"))
		case reply := <-replies:
			if err := ctx.Err(); err != nil {
				return nil, err
			}
			if reply.err != nil {
				return nil, reply.err
			}
			return url.Values{
				"grant_type": {"authorization_code"}, "redirect_uri": {oauth.RedirectURL},
				"code": {reply.code}, "code_verifier": {verifier},
			}, nil
		}
	}
}

func callbackHandler(host, path, state, issuer string, requireIssuer bool, replies chan<- callback) http.Handler {
	var consumed atomic.Bool
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		r.Body = http.MaxBytesReader(w, r.Body, 0)
		if r.Host != host || r.Method != http.MethodGet || r.URL.EscapedPath() != path {
			http.NotFound(w, r)
			return
		}
		values, err := url.ParseQuery(r.URL.RawQuery)
		if err != nil || len(values["state"]) != 1 || subtle.ConstantTimeCompare([]byte(values.Get("state")), []byte(state)) != 1 ||
			!oauthhttp.ValidAuthorizationResult(values) || !oauthhttp.ValidResponseIssuer(values, issuer, requireIssuer) {
			http.Error(w, "Unrecognized login attempt.", http.StatusBadRequest)
			return
		}
		if !consumed.CompareAndSwap(false, true) {
			http.Error(w, "This login attempt is complete.", http.StatusBadRequest)
			return
		}
		reply := callback{code: values.Get("code")}
		switch {
		case values.Get("error") == "access_denied":
			reply.err = ErrAccessDenied
		case values.Get("error") == "server_error" || values.Get("error") == "temporarily_unavailable":
			reply.err = ErrIssuerUnavailable
		case values.Has("error"):
			reply.err = ErrInvalidResponse
		}
		replies <- reply
		if reply.err != nil {
			http.Error(w, "Login failed. Return to the application.", http.StatusBadRequest)
		} else {
			w.Header().Set("Content-Type", "text/plain; charset=utf-8")
			if _, err := io.WriteString(w, "Authorization received. Return to the application.\n"); err != nil {
				panic(http.ErrAbortHandler)
			}
		}
	})
}
