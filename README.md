# ZlynAuth

English | [简体中文](README.zh-CN.md)

[![CI](https://github.com/zanelyn/zlynauth/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/zanelyn/zlynauth/actions/workflows/ci.yml)
[![Go Reference](https://pkg.go.dev/badge/github.com/zanelyn/zlynauth.svg)](https://pkg.go.dev/github.com/zanelyn/zlynauth)
[![Go Version](https://img.shields.io/github/go-mod/go-version/zanelyn/zlynauth)](go.mod)
[![Version](https://img.shields.io/github/v/tag/zanelyn/zlynauth?sort=semver&label=version)](https://github.com/zanelyn/zlynauth/tags)
[![License](https://img.shields.io/badge/License-Apache--2.0-blue)](LICENSE)

[Web Guide](docs/web-sign-in.md) · [Device Flow](docs/device-authorization.md) · [Signing Algorithms](docs/signing-algorithms.md) · [Examples](https://github.com/zanelyn/zlynauth/tree/v0.2.0/examples) · [Feedback](#feedback-and-security) · [Security](SECURITY.md)

ZlynAuth provides OpenID Connect browser sign-in and logout, native OAuth 2.0 authorization, and resource access-token verification for Go applications. Applications choose their trusted issuer, accounts, sessions, and authorization rules.

## Key Capabilities

- **JOSE and JWKS verification** uses the Go standard library and supports ten asymmetric JWS algorithms (`RS256/384/512`, `ES256/384/512`, `PS256/384/512`, and RFC 9864 `Ed25519`). The legacy `EdDSA` identifier is rejected. The `resource` package has no third-party production dependencies.
- **OAuth and OIDC flows** include Authorization Code with PKCE S256, RFC 9207 `iss` validation, RP-Initiated Logout (GET and form POST), Back-Channel Logout 1.0, RFC 8252 loopback login, RFC 8628 Device Authorization Grant, and RFC 8707 Resource Indicators.
- **Resource authorization** uses RFC 9068 JWT verification or RFC 7662 introspection. For HTTP MCP, publish RFC 9728 protected resource metadata and point to it with the `resource_metadata` parameter of the `WWW-Authenticate` Bearer challenge. [Resource example](https://github.com/zanelyn/zlynauth/blob/v0.2.0/examples/resource/README.md)
- **Credential redaction** uses `zlynauth.Secret` and redacted result types for JSON and logging.

## Packages at a Glance

The module path is `github.com/zanelyn/zlynauth`.

| Import | What it provides | Application responsibility | Example |
| --- | --- | --- | --- |
| [`github.com/zanelyn/zlynauth`](https://pkg.go.dev/github.com/zanelyn/zlynauth) | Redacted credentials (`Secret`) and typed JOSE `SigningAlgorithm` constants | Choose registered algorithms and protect plaintext credentials. | — |
| [`github.com/zanelyn/zlynauth/web`](https://pkg.go.dev/github.com/zanelyn/zlynauth/web) | Browser sign-in, verified identity, per-tab `ReturnTo`, RP-Initiated Logout, and Back-Channel Logout verification | Bind local accounts, manage sessions, handle logout receipts atomically, and validate redirect targets. | [`examples/web`](https://github.com/zanelyn/zlynauth/tree/v0.2.0/examples/web) |
| [`github.com/zanelyn/zlynauth/native`](https://pkg.go.dev/github.com/zanelyn/zlynauth/native) | Loopback PKCE login, Device Authorization Grant (`LoginDevice`), [refresh](https://github.com/zanelyn/zlynauth/blob/v0.2.0/examples/native/README.md#store-and-rotate-credentials), and revocation | Open the browser or display device instructions, and persist credentials safely. | [`examples/native`](https://github.com/zanelyn/zlynauth/tree/v0.2.0/examples/native) |
| [`github.com/zanelyn/zlynauth/resource`](https://pkg.go.dev/github.com/zanelyn/zlynauth/resource) | JWT verification or introspection requiring `aud` to contain the configured audience, RFC 9728 metadata, and Bearer challenges | Publish resource metadata, check required scopes, and enforce access control. | [`examples/resource`](https://github.com/zanelyn/zlynauth/tree/v0.2.0/examples/resource) |

## Installation

Requires Go 1.27.4 or later.

```sh
go get github.com/zanelyn/zlynauth@v0.2.0
```

## Quick Start (Web Client)

Register a confidential client with an exact HTTPS callback URL. Call `registerSignIn` once during startup and serve the mux over HTTPS. Import `context`, `errors`, `net/http`, `os`, `github.com/zanelyn/zlynauth`, and `github.com/zanelyn/zlynauth/web`.

```go
func registerSignIn(
	ctx context.Context,
	mux *http.ServeMux,
	admit func(http.ResponseWriter, *http.Request, web.CallbackResult),
) error {
	client, err := web.New(ctx, web.Config{
		Issuer:       "https://id.example.com",
		ClientID:     "my-web-app",
		ClientSecret: zlynauth.NewSecret(os.Getenv("OIDC_CLIENT_SECRET")),
		RedirectURI:  "https://app.example.com/callback",
	})
	if err != nil {
		return err
	}

	mux.HandleFunc("GET /login", func(w http.ResponseWriter, r *http.Request) {
		err := client.Begin(w, r, web.LoginOptions{
			ReturnTo: zlynauth.NewSecret("projects"),
		})
		switch {
		case errors.Is(err, web.ErrTooManyTransactions):
			http.Error(w, "Too many pending sign-ins", http.StatusTooManyRequests)
		case err != nil:
			http.Error(w, "Sign-in unavailable", http.StatusServiceUnavailable)
		}
	})

	mux.HandleFunc("GET /callback", func(w http.ResponseWriter, r *http.Request) {
		result, err := client.Callback(w, r)
		switch {
		case errors.Is(err, web.ErrAccessDenied):
			http.Error(w, "Sign-in declined", http.StatusForbidden)
		case errors.Is(err, web.ErrInvalidCallback):
			http.Error(w, "Sign-in rejected", http.StatusBadRequest)
		case errors.Is(err, web.ErrClientAuthenticationRejected):
			http.Error(w, "Sign-in unavailable", http.StatusInternalServerError)
		case err != nil:
			http.Error(w, "Sign-in unavailable", http.StatusServiceUnavailable)
		default:
			admit(w, r, result)
		}
	})
	return nil
}
```

Apply your login rate limit before serving the `/login` handler. In `admit`, apply your sign-in policy and map `result.Identity.Issuer` and `result.Identity.Subject` to a local account. Create or rotate the local session before setting its cookie. Retain `result.SessionID` with the session if you handle back-channel logout. Map `result.ReturnTo.Value()` to an allowed local route before redirecting. [Web sign-in guide](docs/web-sign-in.md#verified-identity-and-application-policy)

The standalone modules cover sign-in and logout, native login and credential management, and protected API requests.

- [Web sign-in and logout example](https://github.com/zanelyn/zlynauth/tree/v0.2.0/examples/web)
- [Native PKCE and device flow CLI example](https://github.com/zanelyn/zlynauth/tree/v0.2.0/examples/native)
- [Protected API resource example](https://github.com/zanelyn/zlynauth/tree/v0.2.0/examples/resource)

## User Guides

- [Web sign-in, UserInfo, and logout](docs/web-sign-in.md)
- [Device authorization from a CLI](docs/device-authorization.md)
- [Choose signing algorithms and publish verification keys](docs/signing-algorithms.md)
- [Connect Feishu, WeCom, WeChat, or GitHub](docs/upstream-login.md)

## Development and Contributing

Development requires the Go version in [`go.mod`](go.mod), Git 2.40 or later, [Task 3.55.0](https://github.com/go-task/task/releases/tag/v3.55.0), and the [golangci-lint release](https://github.com/golangci/golangci-lint/releases) reported by `go -C engineering tool format version`.

See the local verification commands and race detector setup for [POSIX shells](CONTRIBUTING.md#posix-shell) and [Windows PowerShell](CONTRIBUTING.md#windows-powershell).

```sh
task check               # Check foundation, formatting, architecture, lint, tidy, tests, and builds
task fmt:check           # Check Go formatting and text conventions
task check:staged        # Check the exact bytes staged in Git
task hooks:install       # Install the optional local pre-commit hook
task check:architecture  # Check package boundaries and public signatures
task lint                # Check architecture and lint every module
task test                # Test every module registered in the project policy
task test:race           # Run module tests with the race detector
task build               # Build packages and commands in every registered module
```

Shared Go engineering tooling and conventions are maintained in [`zanelyn/go-foundation`](https://github.com/zanelyn/go-foundation) and pinned in `engineering/go.mod` and `engineering/foundation.lock`.

- [Contributing guide](CONTRIBUTING.md)
- [Project architecture and release flow](docs/architecture.md)
- [Engineering rules](AGENTS.md)
- [Go package and file boundaries](docs/development/structure.md)
- [Formatting and verification](docs/development/verification.md)
- [Git and releases](docs/development/git.md)
- [Documentation rules](docs/AGENTS.md)
- [Acceptance runners](acceptance/README.md)
- [Application sign-in design decision (简体中文)](docs/project/decisions/application-sign-in.md)
- [Release Checklist (简体中文)](docs/v0.2/public-candidate.md)

## Feedback and Security

- Report a bug: [Open a bug report](https://github.com/zanelyn/zlynauth/issues/new?template=bug_report.yml)
- Request a feature or RFC: [Open a feature request](https://github.com/zanelyn/zlynauth/issues/new?template=feature_request.yml)
- Report a security vulnerability: **Do not open a public issue.** Follow the [Security Policy](SECURITY.md) to submit a private report via [GitHub Security Advisories](https://github.com/zanelyn/zlynauth/security/advisories/new).

## License

Copyright 2026 zanelyn

Licensed under the [Apache License 2.0](LICENSE) (Apache-2.0). See [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md) for third-party test-vector attributions and applicable terms.
