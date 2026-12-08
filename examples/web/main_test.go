package main

import "testing"

func TestRunRequiresDistinctApplicationAndIssuerHosts(t *testing.T) {
	const sameHost = "set APP_ORIGIN and OIDC_ISSUER to different hostnames"
	t.Setenv("OIDC_LOGOUT_METHOD", "")
	t.Setenv("OIDC_POST_LOGOUT_REDIRECT_URI", "")
	t.Setenv("OIDC_REQUIRE_BACKCHANNEL_LOGOUT_SESSION_ID", "")
	t.Setenv("APP_ACCOUNTS_JSON", "")

	for _, tc := range []struct {
		name   string
		origin string
		issuer string
		want   string
	}{
		{"different ports", "https://app.example:8443", "https://app.example:9443/issuer", sameHost},
		{"hostname case", "https://app.example", "https://APP.example/issuer", sameHost},
		{"equivalent IPv6 literals", "https://[::1]:8443", "https://[0:0:0:0:0:0:0:1]:9443/issuer", sameHost},
		{"distinct hosts", "https://app.example:8443", "https://issuer.example:8443", "set APP_ACCOUNTS_JSON to a JSON object mapping each issuer to its subject-to-account map"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("APP_ORIGIN", tc.origin)
			t.Setenv("OIDC_ISSUER", tc.issuer)
			if err := run(); err == nil || err.Error() != tc.want {
				t.Fatalf("run() error = %v, want %q", err, tc.want)
			}
		})
	}
}
