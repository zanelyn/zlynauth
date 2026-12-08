# Native book catalog client

This independent Go module reads a catalog over HTTPS with the public native OAuth client. Register a public desktop client with PKCE S256 and loopback redirects at `http://127.0.0.1:{port}/callback` and `http://[::1]:{port}/callback` that permit ephemeral ports. For an issuer-specific registered path, pass `-callback-path` with the same escaped path. Grant the client the `catalog:read` scope for the catalog resource.

`native.Config.Resource` accepts an absolute URI without a fragment, such as `urn:example:catalog`. This CLI requires an HTTPS URL because it sends the bearer token to that address to read the catalog. The endpoint returns a JSON object such as `{"count":4}`.

```sh
go run . -issuer https://id.example -client-id catalog-reader -resource https://catalog.example/catalog
```

Open the printed URL in a browser on the same machine. The example keeps the grant in memory, prints the number of books, and requests revocation when the issuer advertises that endpoint. It trusts system certificate roots by default. Supply `-ca-file <bundle.pem>` to trust a private issuer and catalog. The `examples/resource/` module in the checkout serves the matching catalog endpoint.

If the catalog read succeeds and revocation returns an error, the example keeps the catalog output and reports that it could not confirm revocation. The command exits with status 1 in that case.

Run `go test ./...` in this directory for a self-contained test with a TLS issuer, a distinct catalog endpoint and a real loopback callback.

## Open a browser

The client binds an ephemeral port on `127.0.0.1` first. It tries `[::1]` only if the IPv4 bind fails and the context is still active. Pass `func(context.Context, string) error` to `Client.Login`. Launch the system browser or show the authorization URL locally. `Login` cancels the opener's context when the attempt ends, including on success or timeout. The opener must honor cancellation to stop its own work, since `Login` can return while the opener is still running.

Check the issuer's advertised capabilities for browser login, refresh and revocation. See `docs/issuer-protocol.md` in the checkout.

## Authorize from a headless terminal

Register the device grant for the public client and enable it for the catalog resource. Start the example with the same issuer and resource.

```sh
go run . -device -issuer https://id.example -client-id catalog-reader -resource https://catalog.example/catalog
```

Open the printed verification URL on a trusted device. Enter the displayed user code and confirm the client and requested access. Keep that code private. The CLI waits for authorization without opening a loopback listener, reads the catalog and requests revocation. It refuses instructions containing terminal control characters. The checkout documents polling and errors in `docs/device-authorization.md`.

## Store and rotate credentials

Use `grant.Scopes` to check which operations the access token can perform. An explicit token response `scope` lists the granted permissions, which can be narrower than the request. It must contain one or more RFC 6749 scope tokens separated by single spaces. A null, empty or malformed value makes the exchange fail with `native.ErrInvalidResponse`.

When a login response omits `scope`, the grant carries the scopes requested at login. `client.Refresh(ctx, grant, native.RefreshOptions{})` requests the scopes recorded on the previous grant. To request specific permissions, pass `native.RefreshOptions{Scopes: []string{"catalog:read"}}`. The requested scopes must be within the refresh token's original grant. To omit the request field and request the original grant's scope, use `native.RefreshOptions{OmitScope: true}` with an empty `Scopes` slice. The previous credentials retain the scopes granted to their access token. If the issuer omits `scope` in its response, the refreshed credentials carry the scopes actually requested. When both the request and response omit scope, `grant.Scopes` is nil and the permissions are unknown. This also applies to a refresh using an older record without scopes. [RFC 6749 §§3.3, 6](https://www.rfc-editor.org/rfc/rfc6749.html#section-3.3)

Store each grant under its issuer, client ID and resource. Define a separate type for protected storage with the token strings, expiry and granted scopes. Read the strings with `Secret.Value()` only when preparing the storage record and reconstruct the wrapped tokens with `zlynauth.NewSecret` when loading it. Direct `json.Marshal` of `native.Credentials` writes `"[REDACTED]"` for its tokens. Encode a separate record into the application's protected credential store.

```go
type storedGrant struct {
	AccessToken, RefreshToken string
	Expiry                    time.Time
	Scopes                    []string
}

record := storedGrant{
	AccessToken: grant.AccessToken.Value(), RefreshToken: grant.RefreshToken.Value(), Expiry: grant.Expiry,
	Scopes: slices.Clone(grant.Scopes),
}
// After loading the record for the same issuer, client ID and resource:
grant = native.Credentials{
	AccessToken: zlynauth.NewSecret(record.AccessToken), RefreshToken: zlynauth.NewSecret(record.RefreshToken), Expiry: record.Expiry,
	Scopes: slices.Clone(record.Scopes),
}
```

Keep the plaintext record out of logs, diagnostics and browser responses.

Serialize refreshes for each registration. Read the current record and its version before the network request. After a successful refresh, atomically replace the record only if it still has the version that supplied the refresh token. Persist a rotated refresh token even when `expires_in` is zero. In that case the access token expires immediately.

Use `errors.Is` on the errors declared in `native/errors.go` in the checkout. A browser denial (`ErrAccessDenied`) ends that login attempt. An unsuccessful login leaves any existing registration intact. When a refresh returns `ErrInvalidGrant`, atomically remove the rejected record only if its version is still current, then ask the user to sign in again if that record was removed.

When `Refresh` returns `ErrInvalidScope`, keep the stored grant and review the requested permissions.

If the caller cancels while closing a fully read token response, `Refresh` still returns the issued credentials or the issuer's explicit rejection. Save a successfully rotated refresh token even if the caller's context has since been canceled.

On `ErrIssuerUnavailable`, `ErrInvalidResponse`, cancellation and deadline expiry, keep the stored credentials and leave recovery to the application. The issuer may already have rotated the refresh token before the request failed. Avoid automatic retries because the previous token may have been spent.

## Revoke credentials

`Revoke` returns nil without a request for empty credentials. For a nonempty grant, an omitted revocation endpoint returns `native.ErrRevocationUnavailable`. HTTP 200 returns nil and also covers tokens that were already invalid. Applications decide when to delete their local credentials.

## Run the catalog browser check

From the repository root, follow "Run the browser checks" in `acceptance/README.md` to install Chromium, then run the check.

```sh
uv run --script acceptance/catalog.py
```

Use `--chrome` with an installed Google Chrome to skip the Chromium installation.

The runner builds the native client and resource server separately and starts
`oidc-provider` 9.16.0 with locked dependencies in a temporary directory.
The runner checks the catalog's Bearer challenge and resource metadata over HTTPS
using its temporary CA. Chromium opens the consent screen for `catalog:read`. The native client
completes PKCE S256 at its registered loopback path `/callback/catalog`. The resource verifies the
access token through authenticated introspection, the example prints
`4 books`, and the issuer returns HTTP 200 to the client's revocation request. The built-in fixture also verifies 200, 401 and 403 through both resource validation modes.

[Published v0.2.0 native and resource acceptance record (简体中文)](https://github.com/zanelyn/zlynauth/blob/v0.2.0/docs/v0.2/native-resource.md)
