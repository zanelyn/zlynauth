// The web command demonstrates application-owned accounts and sessions with ZlynAuth.
package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json/v2"
	"errors"
	"log"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/zanelyn/zlynauth"
	"github.com/zanelyn/zlynauth/web"
)

const (
	callbackPath       = "/callback"
	logoutCallbackPath = "/logged-out"
)

func main() {
	log.Fatal(run())
}

func run() error {
	origin, err := url.Parse(os.Getenv("APP_ORIGIN"))
	if err != nil || origin.Scheme != "https" || origin.Hostname() == "" || origin.User != nil ||
		origin.Path != "" || origin.ForceQuery || origin.RawQuery != "" || origin.Fragment != "" {
		return errors.New("set APP_ORIGIN to the HTTPS application origin without a trailing slash")
	}
	issuer := os.Getenv("OIDC_ISSUER")
	// Browser cookies are scoped by hostname regardless of the port.
	if issuerURL, err := url.Parse(issuer); err == nil && sameHostname(origin.Hostname(), issuerURL.Hostname()) {
		return errors.New("set APP_ORIGIN and OIDC_ISSUER to different hostnames")
	}
	logoutMethod := os.Getenv("OIDC_LOGOUT_METHOD")
	switch logoutMethod {
	case "":
		logoutMethod = http.MethodGet
	case http.MethodGet, http.MethodPost:
	default:
		return errors.New("set OIDC_LOGOUT_METHOD to GET or POST")
	}
	postLogoutRedirectURI := os.Getenv("OIDC_POST_LOGOUT_REDIRECT_URI")
	if postLogoutRedirectURI != "" && postLogoutRedirectURI != origin.String()+logoutCallbackPath {
		return errors.New("set OIDC_POST_LOGOUT_REDIRECT_URI to APP_ORIGIN followed by /logged-out")
	}
	clientID := os.Getenv("OIDC_CLIENT_ID")
	var requireSID bool
	if setting := os.Getenv("OIDC_REQUIRE_BACKCHANNEL_LOGOUT_SESSION_ID"); setting != "" {
		requireSID, err = strconv.ParseBool(setting)
		if err != nil {
			return errors.New("set OIDC_REQUIRE_BACKCHANNEL_LOGOUT_SESSION_ID to true or false")
		}
	}
	accounts, err := accountMap(os.Getenv("APP_ACCOUNTS_JSON"), issuer)
	if err != nil {
		return err
	}

	cert, key := os.Getenv("APP_TLS_CERT"), os.Getenv("APP_TLS_KEY")
	if cert == "" || key == "" {
		return errors.New("set APP_TLS_CERT and APP_TLS_KEY to the application TLS certificate and private key files")
	}
	httpClient, err := issuerHTTPClient(os.Getenv("OIDC_CA_FILE"))
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	client, err := web.New(ctx, web.Config{
		Issuer:                            issuer,
		ClientID:                          clientID,
		RequireBackChannelLogoutSessionID: requireSID,
		ClientSecret:                      zlynauth.NewSecret(os.Getenv("OIDC_CLIENT_SECRET")),
		AuthMethod:                        os.Getenv("OIDC_AUTH_METHOD"),
		RedirectURI:                       origin.String() + callbackPath,
		PostLogoutRedirectURI:             postLogoutRedirectURI,
		HTTPClient:                        httpClient,
	})
	if err != nil {
		return errors.New("could not initialize OIDC sign-in, check issuer discovery and client settings")
	}

	app := &application{
		login:        client,
		clientID:     clientID,
		accounts:     accounts,
		sessions:     newSessionStore(),
		logoutMethod: logoutMethod,
	}
	server := &http.Server{
		Addr:    origin.Host,
		Handler: app.routes(),
		BaseContext: func(net.Listener) context.Context {
			// ServeTLS calls this after binding the listener and configuring TLS.
			log.New(os.Stdout, "", 0).Println(`{"event":"listening"}`)
			return context.Background()
		},
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       time.Minute,
	}
	if origin.Port() == "" {
		server.Addr = net.JoinHostPort(origin.Hostname(), "443")
	}
	_ = server.ListenAndServeTLS(cert, key) //nolint:errcheck // This call always returns an error. Report a sanitized message.
	return errors.New("could not serve the application over HTTPS, check the listen address and TLS files")
}

func sameHostname(a, b string) bool {
	aIP, aErr := netip.ParseAddr(a)
	bIP, bErr := netip.ParseAddr(b)
	if aErr == nil && bErr == nil {
		return aIP == bIP
	}
	return strings.EqualFold(a, b)
}

func accountMap(raw, currentIssuer string) (map[string]map[string]string, error) {
	var accounts map[string]map[string]string
	if err := json.Unmarshal([]byte(raw), &accounts); err != nil || len(accounts) == 0 {
		return nil, errors.New("set APP_ACCOUNTS_JSON to a JSON object mapping each issuer to its subject-to-account map")
	}
	for issuer, subjects := range accounts {
		if issuer == "" || len(subjects) == 0 {
			return nil, errors.New("APP_ACCOUNTS_JSON requires a nonempty issuer and account map")
		}
		for subject, account := range subjects {
			if subject == "" || account == "" {
				return nil, errors.New("APP_ACCOUNTS_JSON requires nonempty subjects and local account IDs")
			}
		}
	}
	if len(accounts[currentIssuer]) == 0 {
		return nil, errors.New("APP_ACCOUNTS_JSON requires accounts for OIDC_ISSUER")
	}
	return accounts, nil
}

func issuerHTTPClient(caFile string) (*http.Client, error) {
	if caFile == "" {
		return nil, nil
	}
	// #nosec G304 G703 -- The administrator configures the private CA file at startup.
	certificates, err := os.ReadFile(caFile)
	if err != nil {
		return nil, errors.New("could not read the OIDC_CA_FILE certificate file")
	}
	roots, err := x509.SystemCertPool()
	if err != nil {
		return nil, errors.New("could not load system trust roots")
	}
	if !roots.AppendCertsFromPEM(certificates) {
		return nil, errors.New("OIDC_CA_FILE must contain a PEM certificate")
	}
	return &http.Client{
		Transport: &http.Transport{
			Proxy: http.ProxyFromEnvironment,
			TLSClientConfig: &tls.Config{
				MinVersion: tls.VersionTLS12,
				RootCAs:    roots,
			},
		},
	}, nil
}
