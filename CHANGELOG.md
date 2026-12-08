# Changelog

All notable changes to `github.com/zanelyn/zlynauth` are documented in this file.

The format follows Semantic Versioning (`0.x` uses patch releases for compatible fixes and minor releases for new capabilities or breaking changes).

## [v0.3.0] - 2026-12-08

- Source commit: `a5f72a7e9fb0a8b052575d4d2ebb7ac947fac2e0`
- Module checksum (`sum.golang.org`): `h1:XKqZtZVga8fSGvCQhxiOloJafDSibDnx4yYjF1mPIfQ=`

### Breaking Changes

- **`web` sign-in lifecycle and transaction namespace**:
  - Split login initiation into two steps: `redirect, err := client.Begin(r, opts)` followed by `redirect.Redirect(w, r)` so applications can set headers and cookies before sending the redirect.
  - Replaced `LoginOptions.ReturnTo` / `CallbackResult.ReturnTo` (`MaxReturnToBytes`, `ErrReturnToTooLarge`) with opaque `AppData` (`MaxAppDataBytes` = 1,024 bytes, `ErrAppDataTooLarge`) and bumped the transaction cookie/store namespace to `v2`.
  - Renamed `CanSelectAccount()` to `CanRequestAccountSelection()` and enforced dot-segment-free registered callback and post-logout return URIs with escaped-path and fixed-query routing checks.
  - Renamed back-channel logout verification to `VerifyBackChannelLogout(r)` returning `LogoutEvent.ClientID`, added `ParseLogoutReturn(r)`, enforced valid UTF-8 without ASCII control characters for `LogoutOptions.State`, and separated `ErrTooManyTransactions` (HTTP 429) from `ErrTransactionStoreUnavailable` (HTTP 503).
- **`native` refresh and device flow**:
  - Updated `Client.Refresh` to accept `native.RefreshOptions` (`Scopes`, `OmitScope`) and added `native.ErrInvalidScope`.
  - Wrapped `DeviceAuthorization.VerificationURI` and `VerificationURIComplete` in `zlynauth.Secret`.
- **`resource` Bearer parsing and challenge errors**:
  - Added `resource.ParseBearerHeader` and exported Bearer challenge error constants (`ErrorInvalidRequest`, `ErrorInvalidToken`, `ErrorInsufficientScope`), with local RFC 6750 Bearer syntax validation before calling introspection endpoints.

See [Upgrading from v0.2 to v0.3](README.md#upgrading-from-v02-to-v03) for the field-by-field migration table.

### Added

- `Secret.IsZero()` on root `zlynauth.Secret` to check optional credentials without exposing plaintext.
- Updated standalone examples (`examples/web`, `examples/native`, `examples/resource`), browser acceptance suites, and reference documentation for the v0.3.0 API surface.

## [v0.2.0] - 2026-12-07

- Source commit: `c46a336f648262fbf9b450644a72beeb6070ac62`
- Module checksum (`sum.golang.org`): `h1:zr+fm6n8r/MPvkLHO7zIIDkmoHQrTL6oDi4306sHrpA=`

### Added

- Initial public release of `github.com/zanelyn/zlynauth` with `zlynauth` shared primitives (`Secret`, `SigningAlgorithm`), `web` confidential OIDC client (PKCE S256, RFC 9207 `iss`, UserInfo, RP-Initiated Logout, Back-Channel Logout 1.0), `native` public OAuth client (RFC 8252 loopback PKCE, RFC 8628 Device Authorization Grant, RFC 8707 Resource Indicators, refresh, revocation), and `resource` token verifier (RFC 9068 JWKS with 10 asymmetric algorithms including RFC 9864 `Ed25519`, RFC 7662 introspection, RFC 9728 protected resource metadata).
- Standalone example modules (`examples/web`, `examples/native`, `examples/resource`) and Chromium/Go acceptance runners.

[v0.3.0]: https://github.com/zanelyn/zlynauth/compare/v0.2.0...v0.3.0
[v0.2.0]: https://github.com/zanelyn/zlynauth/releases/tag/v0.2.0
