# Book catalog resource server

This independent Go module serves a catalog with four books. The handler accepts a Bearer access token issued for its registered audience and checks the exact `catalog:read` scope. The same endpoint can be called by the checkout’s `examples/native` client.

Register the catalog with your OAuth issuer and enable the `catalog:read` scope for its clients. Configure these environment variables before starting the server.

| Variable | Value |
| --- | --- |
| `RESOURCE_ISSUER` | Exact HTTPS issuer identifier, including any tenant path. |
| `RESOURCE_URI` | Canonical HTTPS URL of the catalog. The example serves its configured path and accepts a URL without a query. Register this same URL as its audience, for example `https://localhost:8443/catalog`. |
| `RESOURCE_CA_FILE` | Optional PEM trust bundle for the issuer. Defaults to system trust. |
| `RESOURCE_MODE` | `jwks` for signed RFC 9068 access tokens using the algorithm policy in `docs/signing-algorithms.md`, or `introspect` for authenticated introspection. |
| `RESOURCE_CLIENT_ID`, `RESOURCE_CLIENT_SECRET` | The catalog's own introspection registration. Leave both unset in JWKS mode. |
| `APP_TLS_CERT`, `APP_TLS_KEY` | Files containing the server's TLS certificate chain and private key. |
| `APP_LISTEN` | Optional listen address. Defaults to `127.0.0.1:8443`. |

From this directory, run `go run .`. A successful `GET /catalog` returns HTTP 200 with `{"count":4}`. The catalog publishes its issuer, scope and header transport at `/.well-known/oauth-protected-resource/catalog` for the example URL. A missing or rejected credential returns 401 with a Bearer challenge linking to that document. A malformed request returns 400. An accepted token with a missing scope returns 403 with `insufficient_scope` and the required scope. When the issuer cannot supply a trusted verification result the handler returns 503, allowing a later request to retry.

Each issuer HTTP request has a 10-second timeout. Startup allows up to 20 seconds for issuer discovery because OAuth metadata can fall back to OpenID Connect Discovery. Check the issuer's advertised endpoints and the response types accepted for JWKS and introspection. See `docs/issuer-protocol.md` in the checkout.

Pass all `Authorization` field values to `resource.ParseBearerHeader`. It returns a redacted `zlynauth.Secret`. Check `token.IsZero()` for a missing credential and pass `token.Value()` to `VerifyAccessToken` for verification. The catalog challenges a missing credential or another authentication scheme with HTTP 401. Repeated headers and malformed Bearer credentials return HTTP 400. An `access_token` query parameter returns HTTP 400 before any path redirect.

The introspection registration must identify access tokens applicable to this resource. The verifier requires an active result with the matching audience. A response can omit `iss` when the resource uses the authenticated endpoint discovered from its configured issuer. Configure that endpoint and its resource credentials so `active:true` identifies an access token intended for this resource. The catalog then checks the required scope.

Introspection timestamps use integer seconds. Expiry is a hard deadline. An omitted `exp` leaves `Grant.Expiry` zero, and an omitted `sub` leaves `Grant.Subject` empty. Applications that require a delegated user or a bounded token lifetime check these values before granting access.

Reuse one discovered `resource.Issuer` across resource verifiers to share its in-flight introspection budget. The default is 16. Set a positive `resource.IssuerConfig.MaxConcurrentIntrospections` to size the budget for your OP's latency, capacity and the number of application instances. In JWKS mode leave it at zero. When all slots are occupied, verification immediately returns `ErrUnavailable` and the example responds with HTTP 503. A malformed introspection response also yields `ErrUnavailable`.

An introspection HTTP 401 also matches `ErrClientAuthenticationRejected`. The catalog logs a fixed diagnostic and returns HTTP 503. An introspection HTTP 429 with a valid `Retry-After` value suppresses requests for that client ID on the discovered issuer for up to one minute. While that deadline is active, verification immediately returns `ErrUnavailable` and the catalog responds with HTTP 503.

The catalog browser check runs this server alongside the separate native example with a disposable OAuth issuer and Chromium. See `acceptance/README.md` in the checkout for the command. [v0.2 native and resource acceptance record (简体中文)](https://github.com/zanelyn/zlynauth/blob/v0.2.0/docs/v0.2/native-resource.md)
