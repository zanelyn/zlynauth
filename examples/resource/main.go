// The resource command serves a book catalog protected by OAuth access tokens.
package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net/http"
	"net/url"
	"os"
	"path"
	"regexp"
	"strings"
	"time"
	"unicode"

	"github.com/zanelyn/zlynauth"
	"github.com/zanelyn/zlynauth/resource"
)

func main() {
	log.Fatal(run())
}

func run() error {
	mode := os.Getenv("RESOURCE_MODE")
	publicURI := os.Getenv("RESOURCE_URI")
	cfg := resource.Config{
		Audience: publicURI, ClientID: os.Getenv("RESOURCE_CLIENT_ID"),
		ClientSecret: zlynauth.NewSecret(os.Getenv("RESOURCE_CLIENT_SECRET")),
	}
	if err := cfg.Validate(mode); err != nil {
		return err
	}
	cert, key := os.Getenv("APP_TLS_CERT"), os.Getenv("APP_TLS_KEY")
	if cert == "" || key == "" {
		return errors.New("set APP_TLS_CERT and APP_TLS_KEY to the HTTPS certificate and private key files")
	}
	httpClient, err := trustedClient(os.Getenv("RESOURCE_CA_FILE"))
	if err != nil {
		return err
	}
	issuerID := os.Getenv("RESOURCE_ISSUER")
	metadata, err := resource.NewMetadata(publicURI, issuerID, catalogScope)
	if err != nil {
		return err
	}
	issuer, err := discoverIssuer(context.Background(), resource.IssuerConfig{Issuer: issuerID, Mode: mode, HTTPClient: httpClient})
	if err != nil {
		return err
	}
	verifier, err := issuer.Verifier(cfg)
	if err != nil {
		return err
	}
	handler, err := catalogRoutes(verifier, metadata)
	if err != nil {
		return err
	}
	addr := os.Getenv("APP_LISTEN")
	if addr == "" {
		addr = "127.0.0.1:8443"
	}
	server := &http.Server{
		Addr: addr, Handler: handler, ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout: 10 * time.Second, WriteTimeout: 20 * time.Second, IdleTimeout: time.Minute,
	}
	_ = server.ListenAndServeTLS(cert, key) //nolint:errcheck // This call always returns an error. Report a sanitized message.
	return errors.New("could not serve the catalog, check APP_LISTEN and TLS files")
}

const catalogScope = "catalog:read"

const issuerRequestTimeout = 10 * time.Second

func discoverIssuer(ctx context.Context, cfg resource.IssuerConfig) (*resource.Issuer, error) {
	// OAuth metadata can fall back to one OpenID Connect Discovery request.
	ctx, cancel := context.WithTimeout(ctx, 2*issuerRequestTimeout)
	defer cancel()
	return resource.Discover(ctx, cfg)
}

var bearerHeader = regexp.MustCompile(`^(?i:Bearer) +([A-Za-z0-9._~+/-]+=*)$`)

func catalogRoutes(verifier *resource.Verifier, metadata resource.Metadata) (http.Handler, error) {
	catalog, err := url.ParseRequestURI(metadata.Resource)
	if err != nil || catalog.RawQuery != "" || catalog.ForceQuery {
		return nil, errors.New("catalog requires a public RESOURCE_URI without a query")
	}
	exactPath := func(u *url.URL) string {
		pattern := u.EscapedPath()
		if pattern == "" {
			pattern = "/"
		}
		if strings.HasSuffix(pattern, "/") {
			pattern += "{$}"
		}
		return pattern
	}
	catalogPath := exactPath(catalog)
	// ServeMux redirects unclean request paths and cannot register them as GET patterns.
	if path.Clean(catalogPath) != catalogPath {
		return nil, errors.New("catalog requires a canonical RESOURCE_URI path")
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET "+exactPath(metadata.Location), func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if err := json.NewEncoder(w).Encode(metadata); err != nil {
			panic(http.ErrAbortHandler)
		}
	})
	challenge := func(w http.ResponseWriter, status int, code string) {
		value, err := resource.BearerChallenge(metadata.Location.String(), code, catalogScope)
		if err != nil {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		w.Header().Set("WWW-Authenticate", value)
		w.WriteHeader(status)
	}
	mux.HandleFunc("GET "+catalogPath, func(w http.ResponseWriter, r *http.Request) {
		headers := r.Header.Values("Authorization")
		switch {
		case len(headers) > 1 || r.ContentLength != 0:
			challenge(w, http.StatusBadRequest, "invalid_request")
			return
		case len(headers) == 0:
			challenge(w, http.StatusUnauthorized, "")
			return
		}
		scheme := headers[0]
		if end := strings.IndexFunc(scheme, unicode.IsSpace); end >= 0 {
			scheme = scheme[:end]
		}
		if scheme != "" && !strings.EqualFold(scheme, "Bearer") {
			challenge(w, http.StatusUnauthorized, "")
			return
		}
		match := bearerHeader.FindStringSubmatch(headers[0])
		if len(match) == 0 {
			challenge(w, http.StatusBadRequest, "invalid_request")
			return
		}
		grant, err := verifier.VerifyAccessToken(r.Context(), match[1])
		if errors.Is(err, resource.ErrInvalidToken) {
			challenge(w, http.StatusUnauthorized, "invalid_token")
			return
		}
		if err != nil {
			if errors.Is(err, resource.ErrClientAuthenticationRejected) {
				log.Print("introspection client authentication rejected")
			}
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		if !grant.HasScope(catalogScope) {
			challenge(w, http.StatusForbidden, "insufficient_scope")
			return
		}
		w.Header().Set("Content-Type", "application/json")
		if _, err := io.WriteString(w, "{\"count\":4}\n"); err != nil {
			panic(http.ErrAbortHandler)
		}
	})
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Reject query credentials before ServeMux can copy them into a redirect.
		query, err := url.ParseQuery(r.URL.RawQuery)
		if err != nil || query.Has("access_token") {
			challenge(w, http.StatusBadRequest, "invalid_request")
			return
		}
		mux.ServeHTTP(w, r)
	}), nil
}

// trustedClient uses the system trust store by default. An explicit bundle
// limits issuer connections to the authorities chosen by this demonstration.
func trustedClient(caFile string) (*http.Client, error) {
	client := &http.Client{Timeout: issuerRequestTimeout}
	if caFile == "" {
		return client, nil
	}
	// #nosec G304 G703 -- The example operator chooses the trusted CA bundle at startup.
	pem, err := os.ReadFile(caFile)
	roots := x509.NewCertPool()
	if err != nil || !roots.AppendCertsFromPEM(pem) {
		return nil, errors.New("could not load the configured PEM trust bundle")
	}
	client.Transport = &http.Transport{Proxy: http.ProxyFromEnvironment,
		TLSClientConfig: &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12},
	}
	return client, nil
}
