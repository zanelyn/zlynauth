# Web sign-in contract

Import `github.com/zanelyn/zlynauth/web` in the backend of a Web application registered as a confidential OpenID Connect client. Configure one trusted issuer per client and reuse the client across requests. The application owns its routes, account mapping, admission policy and sessions.

## Registration and discovery

The issuer can include fixed routing parameters on its authorization and token endpoints. The client rejects endpoint queries that would prefill protocol parameters such as `state`, `nonce`, `code_challenge` or `grant_type`. The code exchange expects HTTP 200 with a JSON body containing an ID token and a Bearer access token. The client reads the full response within the 1 MiB limit before using either token. [OAuth endpoints and token responses](https://www.rfc-editor.org/rfc/rfc6749.html#section-3.1)

The registered login callback can include fixed query parameters such as `?tenant=west`. The browser controls the incoming query. Use the verified identity and the application's account mapping to decide tenant access. Reserve `code`, `state`, `error`, `error_description`, `error_uri` and `iss` for the authorization response. `web.New` rejects collisions before discovery and preserves the exact registered URI in the authorization request and code exchange.

Supply the issuer's exact HTTPS identifier, client ID, client secret wrapped with `zlynauth.NewSecret`, and registered HTTPS callback URL. Discovery appends `/.well-known/openid-configuration` to the issuer path after trimming the trailing slash. The returned issuer must match the original identifier exactly. Authorization, token, JWKS and any advertised UserInfo endpoint must use HTTPS. Configure the issuer from trusted deployment settings. Discovery can advertise HTTPS endpoints on different hosts. For server-side discovery, token exchange, UserInfo and JWKS, the client uses the supplied HTTP transport and positive timeout and disables redirects. Enforce required network destinations at the transport or network egress boundary. The browser visits authorization and logout endpoints independently of this transport. [OIDC Discovery](https://openid.net/specs/openid-connect-discovery-1_0.html#ProviderConfigurationValidation)

The Web client uses the authorization code flow, a GET callback with query parameters, PKCE S256 and the ID token signing algorithm registered for this client. A nil scopes slice requests `openid`. An explicit empty slice fails registration. If you set scopes, include `openid` and request the optional claims your application uses. Set `Config.AuthMethod` to match the registration. [Issuer metadata and HTTP responses](issuer-protocol.md) · [OAuth security best current practice](https://www.rfc-editor.org/rfc/rfc9700.html#section-2.1)

Set `IDTokenSigningAlgorithm` to the algorithm registered for this client. Its zero value selects `zlynauth.RS256`. Discovery must return a nonempty `id_token_signing_alg_values_supported` array containing that algorithm. With an explicit ES256 registration, an OP advertising only ES256 is accepted. OIDC Discovery requires OPs to advertise RS256; this client checks the algorithm it will actually use. [Algorithm guide](signing-algorithms.md) · [Client registration](https://openid.net/specs/openid-connect-registration-1_0.html#ClientMetadata)

## Browser interaction and callback

`Begin` sets a host-only, Secure, HttpOnly, SameSite=Lax cookie for this attempt and sends a 302 redirect. Each tab can start its own attempt. The provider may reuse its SSO session. To request a choice of account, use `LoginOptions{SelectAccount: true}`. If the provider lists supported prompts, `CanSelectAccount` checks for `select_account`. If it omits the list, the client may send the prompt. The provider determines which interaction it can offer. [Authorization requests](https://openid.net/specs/openid-connect-core-1_0.html#AuthRequest) · [Prompt metadata](https://openid.net/specs/openid-connect-prompt-create-1_0.html#section-4.2)

Apply the gateway or application's login rate limit before every call to `Begin`, including account switching. The default store caps outstanding work per client instance and removes expired entries after ten minutes, including while the client is idle. A shared store must enforce its own capacity and expiry. The deployment owns admission across instances and trusted proxies.

`Begin` counts the pending sign-in cookies for its registration and transaction namespace on the incoming request. Eight such cookies cause `ErrTooManyTransactions`. Simultaneous tab requests can carry the same cookie snapshot and each start a new attempt. The store enforces its total capacity independently.

Use `web.LoginOptions{ReturnTo: zlynauth.NewSecret("projects")}` to remember an application-selected local destination for this attempt. The empty value is valid. The maximum length is `web.MaxReturnToBytes` (1,024 bytes). Oversized destinations return `web.ErrReturnToTooLarge` before the client saves a transaction or sets a cookie. The destination stays on the server and its secret wrapper redacts it in diagnostics. [Public Web API](../web/login.go)

Call `Callback` before committing the HTTP response. The query must carry one state and exactly one nonempty code or error. A malformed query or a mismatched browser binding leaves the valid attempt available.

Web and Native read `authorization_response_iss_parameter_supported` during discovery. With `true`, both success and error callbacks must carry exactly one `iss` matching the configured issuer. With `false` or an omitted field, the clients reject callbacks carrying `iss`. A wrong, repeated, unexpected or required-but-missing `iss` is rejected before consumption. The legitimate callback can still complete. An explicit `null` or any other non-boolean value fails discovery. [RFC 9207 §§2.4–3](https://www.rfc-editor.org/rfc/rfc9207.html#section-2.4)

When multiple issuers omit `iss`, register a distinct redirect URI with each issuer. Bind each exact route to that issuer's `web.Client`. Here `callback` wraps the supplied client's `Callback` method in an HTTP handler.

```go
mux.HandleFunc("GET /callback/work", callback(workClient))
mux.HandleFunc("GET /callback/partner", callback(partnerClient))
```

If cancellation is observed before consumption, the attempt remains available. Once the store confirms consumption, the client clears the binding cookie. A denial, cancellation or verification failure after that point requires a fresh login.

Use `errors.Is` with `ErrAccessDenied` for declined consent, `ErrAccountSelectionUnavailable` for unsupported or unsuccessful account selection, and `ErrInvalidCallback` for a rejected callback. `ErrTooManyTransactions` at sign-in means the browser or store has reached its pending limit. For `ErrProviderUnavailable`, the example returns 503. An explicit token endpoint rejection of the application's credentials yields `ErrClientAuthenticationRejected`. Alert the registration owner and show a generic server error. An unrecognized upstream failure also gets a generic server error. The application can keep the existing session when a user cancels switching accounts.

## Verified identity and application policy

The library exchanges the code using the registered redirect URI and this transaction's verifier. It verifies the ID token signature, issuer, subject, expiry, issuance time, nonce and audience. ZlynAuth accepts a `sub` of 1–255 visible ASCII bytes (`0x21`–`0x7e`). A space anywhere in the subject causes the callback to fail. The audience must include the configured client ID. Allow additional audiences only through `TrustedAudiences`. ZlynAuth requires `azp` for a multi-audience ID token and checks any supplied `azp` against the client ID. When an ID token contains `at_hash`, the client checks it against the access token received in that exchange. UserInfo can supply display claims only for the verified subject. Missing optional profile fields allow sign-in to complete. [ID token validation](https://openid.net/specs/openid-connect-core-1_0.html#IDTokenValidation) · [UserInfo response](https://openid.net/specs/openid-connect-core-1_0.html#UserInfoResponse)

By default the client accepts UserInfo as `application/json`. Set `UserInfoSigningAlgorithm` when the registration requires signed UserInfo. The response must then be `application/jwt`, signed with the registered algorithm, issued by the configured issuer and addressed to this client.

The client requires valid UTF-8 JSON in JWT protected headers and claim documents. Invalid encoding in an ID token rejects sign-in. Invalid encoding in UserInfo leaves the verified ID token identity intact. A correctly encoded Unicode replacement character (U+FFFD) is preserved in profile values.

The client reads claims asserted directly by the issuer. Claim names match exactly and duplicate claim names are rejected. An extension named `SUB` cannot supply or override `sub`. The client ignores the optional aggregated and distributed claim references in `_claim_names` and `_claim_sources`. [OIDC claim types](https://openid.net/specs/openid-connect-core-1_0.html#ClaimTypes)

ID tokens require `exp` and `iat` and may include `nbf`. Signed UserInfo may omit all three. Each supplied timestamp must be a JSON number in seconds since the Unix epoch, exactly representable to the nanosecond in UTC years 1 through 9999. At `exp` the document expires. Issuance and not-before times may be up to 60 seconds ahead of the client clock and must precede any supplied expiry. A failed ID token check rejects the login. A failed signed UserInfo check discards that response and preserves the verified ID token identity.

Request `profile` for optional `Name`, `PreferredUsername` and `Picture` fields, and `email` for `Email` and `EmailVerified`. Matching UserInfo can update each valid display field independently. A malformed field leaves the other fields usable. `EmailVerified` is a pointer to the issuer's boolean assertion about the returned address. A new address clears the previous assertion. A missing, null or malformed assertion for the new address leaves the pointer nil. An assertion without an address is ignored. Bind accounts using the verified issuer and subject. [Standard claims and scopes](https://openid.net/specs/openid-connect-core-1_0.html#ScopeClaims)

On success, `web.CallbackResult.Identity` contains the verified identity and `result.ReturnTo.Value()` returns the exact destination from this attempt. Every error returns a zero result. Use application-selected keys to identify destinations and map them to local routes after applying your admission policy. The example maps `"projects"` and `"settings"` to two local pages. Each admitted callback returns to its own page. [Example routes](https://github.com/zanelyn/zlynauth/blob/v0.2.0/examples/web/routes.go)

JSON encoding of the callback result omits the identity and OP session ID, including when a host struct contains the result. To share identity claims explicitly, encode `result.Identity`. Logging the result directly with `slog` omits the claims. Go's `fmt` can print the underlying string fields when `%#v` traverses a host struct's unexported field, so log selected fields from application objects. [Go formatting rules](https://pkg.go.dev/fmt#hdr-Printing)

Bind the verified issuer and subject to your local account. With pairwise identifiers, the same person can receive different subjects across client sectors. Use the identifier issued for your registration. The application decides whether to create a local session, how long it lives, and how to update other tabs or end the session. [OIDC subject identifiers](https://openid.net/specs/openid-connect-core-1_0.html#SubjectIDTypes)

## Shared pending transactions

The default store is private to one client instance. To handle callbacks after a restart or on another instance, use the client returned by `WithTransactionStore`. Instances in the same registration and trust period share the store and generation. The library scopes the browser bindings and keys to the registration and generation. Store implementations save the payload until the supplied absolute deadline `expiresAt` and atomically consume it only when both key digests match and it is still live. Return `ErrInvalidCallback` for an expired, missing or unmatched attempt. The library exchanges the code after the store returns.

Honor the request context before committing a store mutation. If cancellation is observed before `Consume` commits, leave the attempt available and return the context error. Cancellation during a remote commit or loss of its acknowledgement can leave consumption unknown to the caller. Start a fresh sign-in in that case. With the request context still active, a driver failure, including a store-side timeout, surfaces as `web.ErrTransactionStoreUnavailable`. The example maps that error to HTTP 503 on both `Begin` and `Callback`.

Persist the supplied `[]byte` verbatim in a protected binary column. An in-memory adapter must copy the bytes before retaining them. Return the stored bytes from `Consume`. After consumption, an unsupported version or detectable format corruption returns `web.ErrInvalidCallback` before token exchange. The user can begin a new sign-in. The payload contains the nonce, PKCE verifier and return destination. Keep it out of logs, diagnostics and client responses. [Transaction store contract](../web/transaction.go)

Bind each store adapter to a registration and trust generation. In the same atomic operation as each save or consume, check that this generation is still active. Withdrawing trust changes that marker and invalidates pending work atomically. Assign a fresh generation if the registration is enabled again.

Capture the registration and generation of the client handling the callback. Token exchange runs after `Consume`, outside the storage transaction. Before issuing a session, open a transaction and lock the same trust record that withdrawal updates. Check that the captured registration and generation are still active, then commit the account binding and session together. If the check fails, roll back both writes and ask the user to start a new sign-in. Issue the session cookie only after commit. This also covers a switch from issuer A to B and back to A while a callback from A's first generation is still running.

To check a rolling deployment, pause an old instance after token exchange, withdraw its generation on another instance, then resume the old callback. Verify that it creates neither an account binding nor a session and that a fresh login through the active generation succeeds. The [standalone example](https://github.com/zanelyn/zlynauth/blob/v0.2.0/examples/web/README.md) uses in-memory transactions and application sessions. The [Web acceptance record](v0.2/web-sign-in.md) lists the browser scenarios and Go regressions for transaction isolation.

## Local and provider logout

Local logout invalidates the application's session. Offer a separate action to sign out at the OpenID Provider when `client.SupportsProviderLogout()` reports a discovered HTTPS endpoint. For a return to the application, register a fixed HTTPS URI with the OP and supply that exact string as `PostLogoutRedirectURI`.

1. On a successful callback with a logout-capable OP, the result includes the original verified ID token in `IDTokenHint`. If needed, retain it in the protected server-side session with the exact issuer, client ID and trust generation. Retire it with that session. Keep the hint out of browser storage, application JSON, logs, access traces and diagnostics.
2. Receive a CSRF-protected local POST. Retrieve the hint for the current registration and invalidate the local session before handing control to the OP. Rejection, cancellation, a browser closing and provider outages all leave the local session signed out.
3. Call `client.PrepareLogout(web.LogoutOptions{IDTokenHint: hint})`. Supply only a token previously returned by a successful callback, from trusted server-side storage. Preparation checks its compact format, size and registration offline using the same [token and header size limits](signing-algorithms.md) as login. The OP can recognize an expired ID token as a hint about a recent session, including after signing-key rotation. An empty hint lets the OP identify the registration by its client ID and ask the user to confirm. A missing provider endpoint yields `web.ErrLogoutUnavailable`.
4. For a top-level GET, send a 303 to `request.RedirectURL()`. Including a hint puts the token in that URL, browser history and potentially proxy logs. For a form POST, use `request.Endpoint()` as the action and encode `request.Form()` as hidden fields with `html/template`. This keeps the hint out of the query. The browser still transmits it. Set `Cache-Control: no-store` and `Referrer-Policy: no-referrer` on the handoff and return page. Check the OP's cookie behavior for a cross-site POST. A SPA can navigate to a short-lived, single-use same-origin handoff instead of exposing the hint in API JSON.
5. For a public landing page, omit `State`. To correlate the return, generate an opaque random value per attempt and pass it as `web.LogoutOptions{IDTokenHint: hint, State: zlynauth.NewSecret(state)}`. Store its browser binding independently of the invalidated session and consume it once before taking any action. The library accepts up to 1,024 bytes with a configured return URI. The OP can return after user cancellation. Treat the return as a navigation event and preserve any session created since logout began.

For durable sessions, use a dedicated protected record. Persist only when the verified callback supplies a hint. Restore the hint only after matching the session's issuer, client ID and active trust generation.

```go
type logoutRecord struct {
	Issuer, ClientID, Generation, IDToken string
}

record := logoutRecord{issuer, clientID, generation, result.IDTokenHint.Value()}
// After loading and checking the protected record:
hint := zlynauth.NewSecret(record.IDToken)
```

Direct JSON encoding of a `Secret` writes `"[REDACTED]"`. JSON encoding of `CallbackResult` omits the hint. Keep the storage record out of logs and browser responses.

The [Web example](https://github.com/zanelyn/zlynauth/blob/v0.2.0/examples/web/README.md) demonstrates the host's session and browser responsibilities. [RP-Initiated Logout](https://openid.net/specs/openid-connect-rpinitiated-1_0.html#RPLogout)

## Receive back-channel logout

Register a fixed HTTPS `backchannel_logout_uri` reachable from the OP. A provider that advertises this capability makes `client.SupportsBackChannelLogout()` return true. A normal Web registration can sign in without it. For per-OP-session logout, register `backchannel_logout_session_required: true` and set `web.Config.RequireBackChannelLogoutSessionID`. Construction then requires both support flags, and login and logout each require a valid `sid`. [OIDC Back-Channel Logout 1.0 with Errata Set 1](https://openid.net/specs/openid-connect-backchannel-1_0.html)

When admitting a login, store the verified issuer, client ID, subject and `result.SessionID` with the local session. The session ID comes from the signed ID Token and is independent of the optional `IDTokenHint`. Match its bytes exactly, including spaces. With optional session IDs, a missing or malformed login claim gives an empty result field. A malformed session ID on a logout notification rejects the token.

1. Accept a bounded form-encoded POST at the registered endpoint. Read exactly one nonempty `logout_token` from its body and ignore unknown form fields. Call `client.VerifyLogoutToken(r.Context(), raw)`. The OP sends this request without a browser cookie. The signed token authenticates it.
2. The verifier checks the registered algorithm, issuer, trusted audiences, times and logout event. The protected `typ` may be `logout+jwt`, `application/logout+jwt`, `JWT`, `application/jwt`, or absent. The comparison is ASCII case-insensitive. Other explicit types fail. A `nonce` member also fails, even when null. ID Token, signed UserInfo and logout hint validation reject the back-channel event member regardless of `typ`. A rejected optional UserInfo response leaves the verified ID Token identity available.
3. Within one storage transaction, check for a completed `(issuer, clientID, jti)` receipt. On first delivery, invalidate matching sessions, record completion and save a tombstone for the same scope even when no session exists yet. Constrain every match to this registration. When both subject and session ID are present, require both. A subject alone targets that subject's sessions and a session ID alone targets that session ID. Roll back the receipt, tombstone and invalidations together on failure.
4. Capture the current logout generation at each login start and carry it in the server-side transaction. At session admission, check the verified identity and session ID against matching tombstones committed since that start, under the same lock or database transaction as the session write. This also covers a first callback that finished token verification before the notification arrived. A new login started after the commit can succeed. Redelivery of a completed event preserves that login.
5. Return 200 after commit, including a completed replay or unknown session. Return 400 on an invalid request or processing failure and set `Cache-Control: no-store` on both outcomes. Once the session is gone, requests bearing the old browser cookie lose access. [Runnable handler and store](https://github.com/zanelyn/zlynauth/blob/v0.2.0/examples/web/backchannel.go)

Keep each completed receipt at least until `event.ExpiresAt`. Expiry is exclusive, with no grace period. The library allows 60 seconds for future `iat` or `nbf` and imposes no maximum signing age. For a stricter freshness policy, compare `event.IssuedAt` with the application's clock before applying the event. Keep admission history long enough to cover callbacks paused across token expiry. When discarding history that a pending login still needs, require that login to restart. Set receipt capacity and OP token lifetimes together. If storage fills, fail the operation atomically so the OP can retry. A multi-instance service needs a shared store with a uniqueness constraint on the receipt key and durable session invalidation.
