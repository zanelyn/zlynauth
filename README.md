# ZlynAuth

English | [简体中文](README.zh-CN.md)

[![CI](https://github.com/zanelyn/zlynauth/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/zanelyn/zlynauth/actions/workflows/ci.yml)
[![Go Reference](https://pkg.go.dev/badge/github.com/zanelyn/zlynauth.svg)](https://pkg.go.dev/github.com/zanelyn/zlynauth)
[![Go Version](https://img.shields.io/github/go-mod/go-version/zanelyn/zlynauth)](go.mod)
[![Version](https://img.shields.io/github/v/tag/zanelyn/zlynauth?sort=semver&label=version)](https://github.com/zanelyn/zlynauth/tags)
[![License](https://img.shields.io/badge/License-Apache--2.0-blue)](LICENSE)

[Web Guide](docs/web-sign-in.md) · [Device Flow](docs/device-authorization.md) · [Signing Algorithms](docs/signing-algorithms.md) · [Examples](#examples) · [Feedback](#feedback-and-security) · [Security](SECURITY.md)

ZlynAuth provides OpenID Connect browser sign-in and logout, native OAuth 2.0 authorization, and resource access-token verification for Go applications. Applications choose their trusted issuer, accounts, sessions, and authorization rules.

The examples and guides cover ZlynAuth v0.3.0.

## Key Capabilities

- **JOSE and JWKS verification** uses the Go standard library and supports ten asymmetric JWS algorithms (`RS256/384/512`, `ES256/384/512`, `PS256/384/512`, and RFC 9864 `Ed25519`). The legacy `EdDSA` identifier is rejected. The `resource` package has no third-party production dependencies.
- **OAuth and OIDC flows** include Authorization Code with PKCE S256, RFC 9207 `iss` validation, RP-Initiated Logout (GET and form POST), Back-Channel Logout 1.0, RFC 8252 loopback login, RFC 8628 Device Authorization Grant, and RFC 8707 Resource Indicators.
- **Resource authorization** uses RFC 9068 JWT verification or RFC 7662 introspection. For HTTP MCP, the RFC 9728 protected resource metadata must list at least one issuer in `authorization_servers`. Pass the issuer to `resource.NewMetadata` and advertise the document with `resource_metadata` in the Bearer challenge. The example is in `examples/resource/README.md` in the checkout. [MCP authorization server discovery](https://modelcontextprotocol.io/specification/2026-07-28/basic/authorization/authorization-server-discovery#authorization-server-location)
- **Credential redaction** uses `zlynauth.Secret` and redacted result types for JSON and logging. Check an optional credential with `Secret.IsZero()`.

## Packages at a Glance

The module path is `github.com/zanelyn/zlynauth`.

| Import | What it provides | Application responsibility | Example |
| --- | --- | --- | --- |
| [`github.com/zanelyn/zlynauth`](secret.go) | Redacted credentials (`Secret`) and typed JOSE `SigningAlgorithm` constants | Choose registered algorithms and protect plaintext credentials. | — |
| [`github.com/zanelyn/zlynauth/web`](web) | Browser sign-in, verified identity, per-tab `AppData`, RP-Initiated Logout, and Back-Channel Logout verification | Bind local accounts, manage sessions, handle logout receipts atomically, and validate redirect targets. | `examples/web` |
| [`github.com/zanelyn/zlynauth/native`](native) | Loopback PKCE login, Device Authorization Grant (`LoginDevice`), refresh, and revocation | Open the browser or display device instructions, and persist credentials safely. | `examples/native` |
| [`github.com/zanelyn/zlynauth/resource`](resource) | JWT verification or introspection requiring `aud` to contain the configured audience, RFC 9728 metadata, and Bearer challenges | Read credentials with `ParseBearerHeader`, publish metadata, and enforce scopes and local permissions. | `examples/resource` |

## Install v0.3.0

Requires Go 1.27.4 or later.

```sh
go get github.com/zanelyn/zlynauth@v0.3.0
```

## Upgrading from v0.2 to v0.3

| v0.2 integration | Change for v0.3 |
| --- | --- |
| `LoginOptions.ReturnTo`, `CallbackResult.ReturnTo` | Use `AppData` on both sides. Pack route and admission data together. Replace `MaxReturnToBytes` with `MaxAppDataBytes` (1,024) and `ErrReturnToTooLarge` with `ErrAppDataTooLarge`. During rollout, send pending callbacks to their original version or restart those sign-ins. |
| `client.Begin(w, r, opts)` commits the response | On GET, call `redirect, err := client.Begin(r, opts)`. On success, set application cookies, then call `redirect.Redirect(w, r)`. Map the browser limit to 429 and transaction store exhaustion to 503. |
| `CanSelectAccount()` and application-owned callback routing | Use `CanRequestAccountSelection()`. Register callback and post-logout URLs without dot segments. Route returns to the registered escaped path with the same fixed query values. |
| Application code parses logout requests | Use `VerifyBackChannelLogout(r)` and the verified `event.ClientID` for session invalidation. Use `state, err := client.ParseLogoutReturn(r)` on the landing page. On success, `state.IsZero()` identifies a return without state. |
| Raw random bytes in `LogoutOptions.State` | `PrepareLogout` rejects invalid UTF-8 and ASCII control characters. Encode random bytes with unpadded base64url, keep the encoded value within 1,024 bytes and compare that value on return. |
| `client.Refresh(ctx, creds)` | Pass `native.RefreshOptions{}` to reuse the saved scopes, set `Scopes` to request a specific set, or use `OmitScope: true` to omit the parameter. Keep the saved credentials on `native.ErrInvalidScope`. |
| Device `VerificationURI` is a string | Call `VerificationURI.Value()` when displaying the URI. Use `Secret.IsZero()` to check an optional secret. |
| Application code parses the Authorization header and spells challenge codes | Use `resource.ParseBearerHeader(values []string) (zlynauth.Secret, error)` with `r.Header.Values("Authorization")`. A missing header returns a zero secret and nil. Pass `ErrorInvalidRequest`, `ErrorInvalidToken` or `ErrorInsufficientScope` from `resource` to `BearerChallenge`. |
| Direct token verification | Pass the parsed credential to `VerifyAccessToken(ctx, token.Value())`. The verifier checks RFC 6750 Bearer syntax locally and returns `resource.ErrInvalidToken` for malformed input before contacting the introspection endpoint. |

## Web quick start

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
		handoff, err := client.Begin(r, web.LoginOptions{
			AppData: zlynauth.NewSecret("projects"),
		})
		switch {
		case errors.Is(err, web.ErrTooManyTransactions):
			http.Error(w, "Too many pending sign-ins", http.StatusTooManyRequests)
		case err != nil:
			http.Error(w, "Sign-in unavailable", http.StatusServiceUnavailable)
		default:
			handoff.Redirect(w, r)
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

Apply your login rate limit before serving the `/login` handler. In `admit`, apply your sign-in policy and map `result.Identity.Issuer` and `result.Identity.Subject` to a local account. Create or rotate the local session before setting its cookie. Retain `result.SessionID` with the session if you handle back-channel logout. Map `result.AppData.Value()` to an allowed local route before redirecting. [Web sign-in guide](docs/web-sign-in.md#verified-identity-and-application-policy)

## Examples

The v0.3.0 source tree contains three standalone example modules.

- `examples/web` — Web sign-in and logout example
- `examples/native` — Native PKCE and device flow CLI example
- `examples/resource` — Protected API resource example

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
- [v0.2.0 Release Checklist (简体中文)](docs/v0.2/public-candidate.md)

## Feedback and Security

- Report a bug: [Open a bug report](https://github.com/zanelyn/zlynauth/issues/new?template=bug_report.yml)
- Request a feature or RFC: [Open a feature request](https://github.com/zanelyn/zlynauth/issues/new?template=feature_request.yml)
- Report a security vulnerability: **Do not open a public issue.** Follow the [Security Policy](SECURITY.md) to submit a private report via [GitHub Security Advisories](https://github.com/zanelyn/zlynauth/security/advisories/new).

## License

Copyright 2026 zanelyn

Licensed under the [Apache License 2.0](LICENSE) (Apache-2.0). See [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md) for third-party test-vector attributions and applicable terms.
