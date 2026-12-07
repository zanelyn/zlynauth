package web_test

import (
	"bytes"
	"encoding/json"
	"fmt"
	"log/slog"
	"reflect"
	"strings"
	"testing"

	"github.com/zanelyn/zlynauth"
	"github.com/zanelyn/zlynauth/web"
)

func TestCallbackResultIdentityJSON(t *testing.T) {
	verified := true
	result := web.CallbackResult{Identity: web.Identity{
		Issuer: "https://issuer.example", Subject: "private-subject", Email: "private@example.org",
		Name: "private-name", PreferredUsername: "private-user", Picture: "https://issuer.example/avatar", EmailVerified: &verified,
	}}
	host := struct{ Result web.CallbackResult }{Result: result}
	raw, err := json.Marshal(host)
	if err != nil || string(raw) != `{"Result":{}}` {
		t.Fatal("encoding the host must omit the callback identity")
	}
	var output bytes.Buffer
	slog.New(slog.NewJSONHandler(&output, nil)).Info("callback", slog.Any("host", host))
	var entry struct {
		Host json.RawMessage `json:"host"`
	}
	if err := json.Unmarshal(output.Bytes(), &entry); err != nil || !bytes.Equal(entry.Host, raw) {
		t.Fatal("expected the nested callback result to be redacted in the JSON log")
	}
	raw, err = json.Marshal(result.Identity)
	if err != nil {
		t.Fatal(err)
	}
	var identity web.Identity
	if err := json.Unmarshal(raw, &identity); err != nil || !reflect.DeepEqual(identity, result.Identity) {
		t.Fatal("explicit identity JSON lost verified claims")
	}
}

func TestCallbackAndLogoutDiagnostics(t *testing.T) {
	result := web.CallbackResult{
		Identity: web.Identity{Subject: "private-subject"}, SessionID: "private-session",
		ReturnTo: zlynauth.NewSecret("private-route"), IDTokenHint: zlynauth.NewSecret("private-hint"),
	}
	event := web.LogoutEvent{Issuer: "private-issuer", Subject: "private-subject", SessionID: "private-session", JWTID: "private-jti"}
	for _, tc := range []struct {
		value any
		want  string
	}{{result, "web.CallbackResult"}, {&result, "web.CallbackResult"}, {event, "web.LogoutEvent"}, {&event, "web.LogoutEvent"}} {
		for _, format := range []string{"%v", "%+v", "%#v"} {
			if fmt.Sprintf(format, tc.value) != tc.want {
				t.Errorf("%s did not redact %T", format, tc.value)
			}
		}
	}
	private := struct {
		Operation string
		result    web.CallbackResult
		event     web.LogoutEvent
	}{"session", result, event}
	// fmt can traverse unexported fields without invoking their formatting
	// methods. Only the Secret fields retain their redaction in this case.
	for _, format := range []string{"%v", "%+v", "%#v"} {
		output := fmt.Sprintf(format, private)
		if strings.Contains(output, result.ReturnTo.Value()) || strings.Contains(output, result.IDTokenHint.Value()) {
			t.Fatal("formatting unexported fields exposed a secret")
		}
	}
	encoded, err := json.Marshal(private)
	if err != nil || string(encoded) != `{"Operation":"session"}` {
		t.Fatal("JSON exposed unexported callback or logout fields", err)
	}
}

func TestSignInDiagnosticsOmitCredentials(t *testing.T) {
	cfg := discoveryConfig(t, false)
	cfg.ClientSecret = zlynauth.NewSecret("private-client-secret")
	client, err := web.New(t.Context(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	options := web.LoginOptions{ReturnTo: zlynauth.NewSecret("private-app-state")}
	result := web.CallbackResult{ReturnTo: zlynauth.NewSecret("private-app-state"), IDTokenHint: zlynauth.NewSecret("private-hint"),
		Identity: web.Identity{Subject: "private-subject", Name: "private-name", Email: "private@example.org"},
	}
	type application struct {
		Config web.Config
		Client *web.Client
	}
	app := application{cfg, client}
	private := struct {
		config  web.Config
		options web.LoginOptions
		result  web.CallbackResult
	}{cfg, options, result}
	for _, tc := range []struct {
		name  string
		value any
	}{
		{"config", cfg}, {"config pointer", &cfg},
		{"credential", cfg.ClientSecret}, {"credential pointer", &cfg.ClientSecret},
		{"options", options}, {"result", result}, {"result pointer", &result}, {"client", client}, {"client value", *client},
		{"application", app}, {"application pointer", &app},
		{"private fields", private}, {"private fields pointer", &private},
	} {
		t.Run(tc.name, func(t *testing.T) {
			check := func(format, output string) {
				t.Helper()
				for _, secret := range []string{cfg.ClientSecret.Value(), options.ReturnTo.Value(), result.IDTokenHint.Value()} {
					if strings.Contains(output, secret) {
						t.Errorf("%s exposed a credential", format)
					}
				}
			}
			for _, format := range []string{"%v", "%+v", "%#v"} {
				check(format, fmt.Sprintf(format, tc.value))
			}
			encoded, err := json.Marshal(tc.value)
			if err != nil {
				t.Fatal(err)
			}
			check("JSON", string(encoded))

			var output bytes.Buffer
			for _, handler := range []slog.Handler{slog.NewTextHandler(&output, nil), slog.NewJSONHandler(&output, nil)} {
				output.Reset()
				slog.New(handler).Info("diagnostic", slog.Any("value", tc.value))
				if output.Len() == 0 || strings.Contains(output.String(), "!ERROR") {
					t.Fatal("log handler could not encode the diagnostic")
				}
				check("slog", output.String())
				if tc.name == "result" || tc.name == "result pointer" {
					for _, claim := range []string{result.Identity.Name, result.Identity.Email, result.Identity.Subject} {
						if strings.Contains(output.String(), claim) {
							t.Fatal("slog exposed identity claims")
						}
					}
				}
			}
		})
	}
}
