// Command device exercises public native operations that the one-shot catalog example does not expose.
package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"log"
	"net/http"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/zanelyn/zlynauth/native"
)

func main() {
	roots := x509.NewCertPool()
	pem, err := os.ReadFile(os.Getenv("APP_TLS_CERT"))
	if err != nil || !roots.AppendCertsFromPEM(pem) {
		log.Fatal("could not load fixture root")
	}
	httpClient := &http.Client{
		Transport:     &http.Transport{TLSClientConfig: &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12}},
		Timeout:       10 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	catalog := os.Getenv("RESOURCE_URI")
	id := os.Getenv("OIDC_CLIENT_ID")
	client, err := native.New(native.Config{
		Issuer: os.Getenv("OIDC_ISSUER"), ClientID: id, Resource: catalog,
		Scopes: []string{"catalog:read", "catalog:list", "catalog:write"}, HTTPClient: httpClient,
	})
	if err != nil {
		log.Fatal("could not configure device client")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	grant, err := client.LoginDevice(ctx, func(_ context.Context, auth native.DeviceAuthorization) error {
		_, err := fmt.Printf("Verification URL: %s\nUser code: %s\n", auth.VerificationURI.Value(), auth.UserCode.Value())
		return err
	})
	if id == "expiring-device" && errors.Is(err, native.ErrDeviceCodeExpired) && grant.AccessToken.IsZero() {
		fmt.Println("expired")
		return
	}
	if err != nil || grant.RefreshToken.IsZero() {
		log.Fatal("device grant failed")
	}
	granted := []string{"catalog:list", "catalog:read"}
	slices.Sort(grant.Scopes)
	if !slices.Equal(grant.Scopes, granted) {
		log.Fatal("unexpected consented scopes")
	}
	checkCatalog(ctx, httpClient, catalog, grant, http.StatusOK, "")
	checkCatalog(ctx, httpClient, os.Getenv("FIXTURE_OTHER_CATALOG"), grant, http.StatusUnauthorized, "invalid_token")
	grant, err = client.Refresh(ctx, grant, native.RefreshOptions{})
	if err != nil {
		log.Fatal("refresh failed")
	}
	slices.Sort(grant.Scopes)
	if !slices.Equal(grant.Scopes, granted) {
		log.Fatal("refresh changed consented scopes")
	}
	checkCatalog(ctx, httpClient, catalog, grant, http.StatusOK, "")
	grant, err = client.Refresh(ctx, grant, native.RefreshOptions{Scopes: []string{"catalog:list"}})
	if err != nil || !slices.Equal(grant.Scopes, []string{"catalog:list"}) {
		log.Fatal("narrower refresh failed")
	}
	checkCatalog(ctx, httpClient, catalog, grant, http.StatusForbidden, "insufficient_scope")
	if client.Revoke(ctx, grant) != nil {
		log.Fatal("revocation failed")
	}
	checkCatalog(ctx, httpClient, catalog, grant, http.StatusUnauthorized, "invalid_token")
	fmt.Println("checked")
}

func checkCatalog(ctx context.Context, client *http.Client, uri string, grant native.Credentials, status int, challenge string) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, uri, nil)
	if err != nil {
		log.Fatal("invalid fixture resource")
	}
	req.Header.Set("Authorization", "Bearer "+grant.AccessToken.Value())
	response, err := client.Do(req)
	if err != nil {
		log.Fatal("resource request failed")
	}
	response.Body.Close()
	if response.StatusCode != status ||
		(challenge != "" && !strings.Contains(response.Header.Get("WWW-Authenticate"), `error="`+challenge+`"`)) {
		log.Fatal("unexpected resource status or challenge")
	}
}
