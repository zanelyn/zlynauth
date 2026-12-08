// Command native reads a book catalog with an in-memory public-client grant.
package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"slices"
	"strings"
	"time"
	"unicode"

	"github.com/zanelyn/zlynauth/native"
)

func main() { os.Exit(execute()) }

func execute() int {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	var cfg native.Config
	flag.StringVar(&cfg.Issuer, "issuer", "", "Trusted HTTPS authorization server")
	flag.StringVar(&cfg.ClientID, "client-id", "", "Registered public native client ID")
	flag.StringVar(&cfg.CallbackPath, "callback-path", "", "Registered loopback path (defaults to /callback)")
	flag.StringVar(&cfg.Resource, "resource", "", "HTTPS book catalog URL and OAuth resource identifier")
	caFile := flag.String("ca-file", "", "PEM certificate authorities trusted for the issuer and catalog")
	device := flag.Bool("device", false, "Authorize on a separate device using a verification URL and user code")
	flag.Parse()
	httpClient, err := trustedClient(*caFile)
	if err != nil {
		_, _ = fmt.Fprintln(os.Stderr, err)
		return 1
	}
	cfg.HTTPClient = httpClient
	open := func(_ context.Context, location string) error {
		return displayBrowserURL(os.Stderr, location)
	}
	login := func(ctx context.Context, client *native.Client) (native.Credentials, error) {
		if *device {
			return client.LoginDevice(ctx, func(_ context.Context, auth native.DeviceAuthorization) error {
				return displayDevice(os.Stderr, auth.VerificationURI.Value(), auth.UserCode.Value())
			})
		}
		return client.Login(ctx, open)
	}
	return runCatalog(ctx, cfg, login, os.Stdout, os.Stderr)
}

// Refuse to print a modified code or let an issuer-controlled string send
// terminal commands. Only the person completing this login should see the code.
func displayBrowserURL(output io.Writer, location string) error {
	if strings.ContainsFunc(location, func(r rune) bool { return !unicode.IsPrint(r) }) {
		return errors.New("authorization URL contains non-printable characters")
	}
	_, err := fmt.Fprintln(output, "Open this URL in your local browser:", location)
	return err
}

func displayDevice(output io.Writer, verificationURI, code string) error {
	unsafeRune := func(r rune) bool { return !unicode.IsPrint(r) }
	if strings.ContainsFunc(verificationURI, unsafeRune) || strings.ContainsFunc(code, unsafeRune) {
		return errors.New("device instructions contain non-printable characters")
	}
	_, err := fmt.Fprintf(output, "Verification URL: %s\nUser code: %s\n", verificationURI, code)
	return err
}

type catalogLogin func(context.Context, *native.Client) (native.Credentials, error)

func runCatalog(ctx context.Context, cfg native.Config, login catalogLogin, output, diagnostics io.Writer) int {
	catalogErr, revokeErr := readCatalog(ctx, cfg, login, output)
	if catalogErr == nil && revokeErr == nil {
		return 0
	}
	// Local errors can contain URL or transport data.
	message := "Catalog read succeeded. "
	if catalogErr != nil {
		message = "Catalog request failed.\n"
	}
	switch {
	case errors.Is(revokeErr, native.ErrRevocationUnavailable):
		message += "The issuer did not advertise a revocation endpoint.\n"
	case revokeErr != nil:
		message += "Revocation could not be confirmed.\n"
	}
	_, _ = io.WriteString(diagnostics, message) //nolint:errcheck // The command still exits with status 1.
	return 1
}

func readCatalog(ctx context.Context, cfg native.Config, login catalogLogin, output io.Writer) (result, revokeErr error) {
	// This example also uses the resource identifier as the Bearer's destination.
	catalogURL, err := url.Parse(cfg.Resource)
	if err != nil || catalogURL.Scheme != "https" || catalogURL.Hostname() == "" || catalogURL.User != nil {
		return errors.New("invalid HTTPS catalog URL"), nil
	}
	cfg.Scopes = []string{"catalog:read"}
	client, err := native.New(cfg)
	if err != nil {
		return err, nil
	}
	grant, err := login(ctx, client)
	if err != nil {
		return err, nil
	}
	defer func() {
		cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
		defer cancel()
		revokeErr = client.Revoke(cleanup, grant)
	}()
	if !slices.Contains(grant.Scopes, "catalog:read") {
		return errors.New("catalog read permission was not granted"), nil
	}
	if !grant.Expiry.IsZero() && !time.Now().Before(grant.Expiry) {
		return errors.New("access token expired before catalog request"), nil
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, cfg.Resource, nil)
	if err != nil {
		return err, nil
	}
	req.Header.Set("Authorization", "Bearer "+grant.AccessToken.Value())
	req.Header.Set("Accept", "application/json")
	httpClient := &http.Client{Timeout: 10 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	if cfg.HTTPClient != nil {
		httpClient.Transport = cfg.HTTPClient.Transport
	}
	// #nosec G704 -- The deployment-configured HTTPS catalog is the grant's resource.
	resp, err := httpClient.Do(req)
	if err != nil {
		return err, nil
	}
	defer func() { result = errors.Join(result, resp.Body.Close()) }()
	if resp.StatusCode != http.StatusOK {
		return errors.New("catalog access failed"), nil
	}
	var catalog struct {
		Count *int `json:"count"`
	}
	body, err := io.ReadAll(http.MaxBytesReader(nil, resp.Body, 1<<20))
	if err != nil {
		return err, nil
	}
	if err := json.Unmarshal(body, &catalog); err != nil || catalog.Count == nil || *catalog.Count < 0 {
		return errors.New("invalid catalog response"), nil
	}
	_, err = fmt.Fprintf(output, "%d books\n", *catalog.Count)
	return err, nil
}

// trustedClient uses the system trust store by default. An explicit bundle
// limits issuer connections to the authorities chosen by this demonstration.
func trustedClient(caFile string) (*http.Client, error) {
	if caFile == "" {
		return nil, nil
	}
	// #nosec G304 G703 -- The example operator chooses the trusted CA bundle at startup.
	pem, err := os.ReadFile(caFile)
	roots := x509.NewCertPool()
	if err != nil || !roots.AppendCertsFromPEM(pem) {
		return nil, errors.New("could not load the configured PEM trust bundle")
	}
	return &http.Client{Transport: &http.Transport{Proxy: http.ProxyFromEnvironment,
		TLSClientConfig: &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12},
	}}, nil
}
