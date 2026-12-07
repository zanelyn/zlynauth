package native

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/zanelyn/zlynauth"
)

func scopeClient(t *testing.T, requested []string, token http.HandlerFunc) *Client {
	t.Helper()
	mux := http.NewServeMux()
	issuer := httptest.NewTLSServer(mux)
	t.Cleanup(issuer.Close)
	mux.HandleFunc("GET /.well-known/oauth-authorization-server", func(w http.ResponseWriter, _ *http.Request) {
		writeTestResponse(t, w, `{"response_types_supported":["code"],"issuer":"`+issuer.URL+`","authorization_endpoint":"`+issuer.URL+`/authorize","token_endpoint":"`+issuer.URL+`/token","grant_types_supported":["authorization_code","refresh_token"],"token_endpoint_auth_methods_supported":["none"],"code_challenge_methods_supported":["S256"]}`)
	})
	mux.HandleFunc("POST /token", token)
	client, err := New(Config{Issuer: issuer.URL, ClientID: "native", Resource: "https://library.example/books", Scopes: requested, HTTPClient: issuer.Client()})
	if err != nil {
		t.Fatal(err)
	}
	return client
}

func TestGrantedScopesAcrossRefresh(t *testing.T) {
	requested := []string{"catalog:read", "catalog:write", "search"}
	client := scopeClient(t, requested, func(w http.ResponseWriter, r *http.Request) {
		switch r.PostFormValue("grant_type") {
		case "authorization_code":
			writeTestResponse(t, w, `{"access_token":"first","token_type":"Bearer","refresh_token":"original","scope":"catalog:read search"}`)
		case "refresh_token":
			switch r.PostFormValue("refresh_token") {
			case "original":
				if r.PostFormValue("scope") != "catalog:read search" {
					t.Error("refresh did not request the scopes granted at login")
				}
				writeTestResponse(t, w, `{"access_token":"second","token_type":"Bearer","refresh_token":"rotated","scope":"catalog:read"}`)
			case "rotated":
				if r.PostFormValue("scope") != "catalog:read" {
					t.Error("refresh did not request the narrower scope")
				}
				writeTestResponse(t, w, `{"access_token":"third","token_type":"Bearer"}`)
			default:
				t.Error("unexpected refresh token")
			}
		default:
			t.Error("unexpected grant type")
		}
	})
	first, err := client.Login(t.Context(), func(ctx context.Context, raw string) error {
		authorize, err := url.Parse(raw)
		if err != nil || authorize.Query().Get("scope") != strings.Join(requested, " ") {
			return errors.New("incorrect requested scopes")
		}
		return completeLoginCallback(ctx, raw)
	})
	if err != nil || !slices.Equal(first.Scopes, []string{"catalog:read", "search"}) {
		t.Fatalf("login scopes = %q, error %v", first.Scopes, err)
	}
	second, err := client.Refresh(t.Context(), first)
	if err != nil || !slices.Equal(second.Scopes, []string{"catalog:read"}) {
		t.Fatalf("first refresh scopes = %q, error %v", second.Scopes, err)
	}
	third, err := client.Refresh(t.Context(), second)
	if err != nil || !slices.Equal(third.Scopes, second.Scopes) || third.RefreshToken.Value() != "rotated" {
		t.Fatalf("second refresh scopes = %q, error %v", third.Scopes, err)
	}
	third.Scopes[0] = "changed"
	if second.Scopes[0] != "catalog:read" {
		t.Fatal("refresh shared its scope slice with the previous grant")
	}
}

func TestOmittedGrantScope(t *testing.T) {
	for _, tc := range []struct {
		name       string
		configured []string
		want       []string
	}{
		{"requested", []string{"read", "write"}, []string{"read", "write"}},
		{"nil", nil, nil}, {"empty", []string{}, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			client := scopeClient(t, tc.configured, func(w http.ResponseWriter, r *http.Request) {
				if r.PostFormValue("scope") != "" {
					t.Error("unexpected scope in token request")
				}
				writeTestResponse(t, w, `{"access_token":"access","token_type":"Bearer","refresh_token":"refresh"}`)
			})
			grant, err := client.Login(t.Context(), completeLoginCallback)
			if err != nil || !reflect.DeepEqual(grant.Scopes, tc.want) {
				t.Fatalf("login scopes = %#v, error %v", grant.Scopes, err)
			}
			if len(grant.Scopes) > 0 {
				grant.Scopes[0] = "changed"
				if next, err := client.Login(t.Context(), completeLoginCallback); err != nil || !slices.Equal(next.Scopes, tc.want) {
					t.Fatal("login grant shared its scopes with the client")
				}
			}
			old := Credentials{RefreshToken: grant.RefreshToken}
			refreshed, err := client.Refresh(t.Context(), old)
			if err != nil || refreshed.Scopes != nil {
				t.Fatalf("refresh with no stored scope returned %#v, error %v", refreshed.Scopes, err)
			}
		})
	}
}

func TestMalformedGrantScope(t *testing.T) {
	for _, field := range []string{`null`, `""`, `42`, `["read"]`, `" read"`, `"read "`, `"read  write"`, `"read\twrite"`, `"read\\write"`, `"read\"write"`, `"r茅ad"`, `"read","scope":"write"`} {
		t.Run(field, func(t *testing.T) {
			client := scopeClient(t, []string{"read"}, func(w http.ResponseWriter, _ *http.Request) {
				writeTestResponse(t, w, `{"access_token":"access","token_type":"Bearer","refresh_token":"rotated","scope":`+field+`}`)
			})
			check := func(grant Credentials, err error) {
				t.Helper()
				if !errors.Is(err, ErrInvalidResponse) || !reflect.ValueOf(grant).IsZero() {
					t.Fatal("malformed grant scope produced credentials or an unexpected error", err)
				}
			}
			check(client.Login(t.Context(), completeLoginCallback))
			check(client.Refresh(t.Context(), Credentials{RefreshToken: zlynauth.NewSecret("previous"), Scopes: []string{"read"}}))
		})
	}
}
