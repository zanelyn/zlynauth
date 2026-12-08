// Command ed25519 serves the loopback endpoints used by the OP acceptance runner.
package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"time"

	"github.com/zanelyn/zlynauth"
	"github.com/zanelyn/zlynauth/resource"
	"github.com/zanelyn/zlynauth/web"
)

func main() {
	pem, err := os.ReadFile(os.Getenv("APP_TLS_CERT"))
	roots := x509.NewCertPool()
	if err != nil || !roots.AppendCertsFromPEM(pem) {
		log.Fatal("could not load fixture root")
	}
	httpClient := &http.Client{
		Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12}},
		Timeout:   10 * time.Second,
	}
	issuerID, origin, clientID := os.Getenv("OIDC_ISSUER"), os.Getenv("APP_ORIGIN"), os.Getenv("OIDC_CLIENT_ID")
	ctx := context.Background()
	client, err := web.New(ctx, web.Config{
		Issuer: issuerID, ClientID: clientID, ClientSecret: zlynauth.NewSecret(os.Getenv("OIDC_CLIENT_SECRET")),
		RedirectURI: origin + "/callback", Scopes: []string{"openid", "profile"}, HTTPClient: httpClient,
		IDTokenSigningAlgorithm: zlynauth.Ed25519, UserInfoSigningAlgorithm: zlynauth.Ed25519,
	})
	if err != nil {
		log.Fatal("could not discover Web provider")
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /login", func(w http.ResponseWriter, r *http.Request) {
		redirect, err := client.Begin(r, web.LoginOptions{})
		if err != nil {
			http.Error(w, "could not begin sign-in", http.StatusInternalServerError)
			return
		}
		redirect.Redirect(w, r)
	})
	mux.HandleFunc("GET /callback", func(w http.ResponseWriter, r *http.Request) {
		result, err := client.Callback(w, r)
		if err != nil || result.Identity.Issuer != issuerID || result.Identity.Subject != os.Getenv("FIXTURE_SUBJECT") ||
			result.Identity.Name != os.Getenv("FIXTURE_NAME") {
			http.Error(w, "identity or profile verification failed", http.StatusBadRequest)
			return
		}
		fmt.Fprint(w, "Verified identity and UserInfo profile")
	})
	for path, algorithms := range map[string][]zlynauth.SigningAlgorithm{
		"default": nil, "explicit": {zlynauth.Ed25519}, "excluded": {zlynauth.RS256},
	} {
		issuer, err := resource.Discover(ctx, resource.IssuerConfig{
			Issuer: issuerID, Mode: resource.JWKS, HTTPClient: httpClient, AccessTokenSigningAlgorithms: algorithms,
		})
		if err != nil {
			log.Fatal("could not discover resource issuer")
		}
		verifier, err := issuer.Verifier(resource.Config{Audience: os.Getenv("RESOURCE_URI")})
		if err != nil {
			log.Fatal("could not construct resource verifier")
		}
		mux.HandleFunc("GET /catalog/"+path, func(w http.ResponseWriter, r *http.Request) {
			token, err := resource.ParseBearerHeader(r.Header.Values("Authorization"))
			if errors.Is(err, resource.ErrMalformedAuthorization) {
				catalogChallenge(w, http.StatusBadRequest, resource.ErrorInvalidRequest)
				return
			}
			if token.IsZero() {
				catalogChallenge(w, http.StatusUnauthorized, "", "catalog:read")
				return
			}
			grant, err := verifier.VerifyAccessToken(r.Context(), token.Value())
			switch {
			case errors.Is(err, resource.ErrInvalidToken):
				catalogChallenge(w, http.StatusUnauthorized, resource.ErrorInvalidToken)
			case err != nil:
				w.WriteHeader(http.StatusServiceUnavailable)
			case grant.ClientID != clientID:
				w.WriteHeader(http.StatusForbidden)
			case !grant.HasScope("catalog:read"):
				catalogChallenge(w, http.StatusForbidden, resource.ErrorInsufficientScope, "catalog:read")
			default:
				w.WriteHeader(http.StatusOK)
			}
		})
	}
	server := &http.Server{
		Addr: os.Getenv("APP_LISTEN"), Handler: mux, ReadHeaderTimeout: 5 * time.Second,
		BaseContext: func(net.Listener) context.Context {
			fmt.Println(`{"event":"listening"}`)
			return ctx
		},
	}
	log.Fatal(server.ListenAndServeTLS(os.Getenv("APP_TLS_CERT"), os.Getenv("APP_TLS_KEY")))
}

func catalogChallenge(w http.ResponseWriter, status int, code string, scopes ...string) {
	value, err := resource.BearerChallenge("", code, scopes...)
	if err != nil {
		w.WriteHeader(http.StatusInternalServerError)
		return
	}
	w.Header().Set("WWW-Authenticate", value)
	w.WriteHeader(status)
}
