# Acceptance

## Independent Go consumers

Run the Python commands from the repository root with assertions enabled. The runner builds and tests the Web, Native and Resource examples with `GOWORK=off`, removes their local replacements and runs `go mod verify`. Each online run uses a fresh temporary module cache.

| When | Command | What it verifies |
| --- | --- | --- |
| Before publication, for a candidate commit or CI build | `python acceptance/consumer.py --revision <commit>` | The SDK and all three example modules come from that same Git object. The runner serves the SDK through a temporary file proxy under a synthetic version and prints its checksum. |
| Before committing working-tree changes | `python acceptance/consumer.py --revision <tree>` | Supply a Git tree object containing the intended edits and new files. `HEAD` alone selects the last commit. |
| After v0.3.0 is published | `python acceptance/consumer.py v0.3.0` | Run **from a checkout of the v0.3.0 tag**. The runner takes the examples from that checkout and fetches the exact module version from the consumer's proxy. |

For the post-publication check, set `GOPROXY` to the single distribution proxy used by consumers, with `GOSUMDB=sum.golang.org` and `GONOSUMDB=none`. Record the version and checksum together. Compare checksums only for the same module path and exact version. A synthetic snapshot version has its own checksum.

To verify a historical release, check out its corresponding tag first and run **that tag's** consumer runner and examples against its exact version. An offline recheck with `--offline <version>` requires an installed toolchain and a populated module cache. It verifies the cached module. Use the online check to establish release availability.

## Browser acceptance

The browser runners start the pinned open-source `oidc-provider` locally with disposable registrations and HTTPS. The Web runner uses two separately configured issuers with one application binary. It verifies that local sign-out and cancelling provider sign-out preserve SSO. Confirming provider sign-out via GET or form POST requires fresh credentials and preserves the other browser's app and provider sessions. The second issuer exercises local sign-out when discovery omits the end-session endpoint.

The catalog runner authorizes a native client, discovers the protected API and checks that the issuer returns HTTP 200 to the revocation request. It also runs the catalog in both JWKS and authenticated introspection modes. In each mode real issuer tokens exercise the correct audience and scope (200), a different audience (401), and insufficient scope (403). Both runners build the consumer modules with `GOWORK=off`.

The Ed25519 runner registers a client for `Ed25519` ID tokens and signed UserInfo. The issuer publishes both an RSA key and an Ed25519 key. The runner checks both protected algorithms and requires the Web callback to return a name issued only in the signed UserInfo response. It presents the same provider-issued RFC 9068 `at+jwt` to three protected endpoints. The default and Ed25519-only resource policies must return 200. The RS256-only policy must return 401 with `invalid_token`.

The back-channel runner signs Alice into the Web example in two isolated browser contexts and Bob in a third. The browser signs out directly at the OP while the RP session is live. The OP posts its signed notification over HTTPS to the registered RP. With a session ID, only the matching Alice session closes. With a subject-only registration, both Alice sessions close. Bob stays signed in and all original RP cookies remain in the browsers. Re-delivering the same notification after Alice signs in again leaves her new session live.

The runner also builds the same example with its receipt capacity reduced to one using a temporary Go build overlay. It fills the store with a genuine OP notification, checks that the next notification returns 400 and preserves the target session, then retries the exact body after the first receipt expires. This check waits for the pinned OP's two-minute logout token lifetime.

The device runner starts the public CLI with `--device` and a registration with no redirect URIs. A separate browser enters the displayed user code, confirms it and grants consent. The OP observes `authorization_pending` before the CLI reads four books and revokes its bearer. A second public-API consumer receives two of its three requested scopes. It uses the same opaque bearer against two introspecting catalogs to check audience enforcement, refreshes with the granted scopes, uses explicit `RefreshOptions.Scopes` to narrow to a scope that cannot read books, and revokes. The runner checks 200, 401 and 403 at the catalogs and observes `active: false` at introspection after revocation. Separate runs exercise denial at the consent screen and an unapproved grant for which the OP returns `authorization_pending` before the client reports `expired`.

### Run the browser checks

Use a Git checkout, the Go version in [go.mod](../go.mod), Node.js 22.23.4 or later with npm, and uv with Python 3.11 or later. The first run needs network access to install dependencies.

- On supported Ubuntu and Debian releases, install Chromium and its system libraries with `uvx --from playwright==1.65.3 playwright install --with-deps chromium`.
- On Windows and macOS, install Chromium with `uvx --from playwright==1.65.3 playwright install chromium`.

Run the checks from the repository root.

```sh
uv run --script acceptance/run.py
uv run --script acceptance/catalog.py
uv run --script acceptance/ed25519.py
uv run --script acceptance/backchannel.py
uv run --script acceptance/device.py
```

Pass `--chrome` to use installed Chrome. To test an already running issuer, register the Web example's exact callback and run `uv run --script acceptance/run.py --external` with the registration in the environment. Sign in and consent on the issuer's own screen. The checkout includes setup instructions in `examples/web/README.md`.

To try the catalog with an already running issuer, register and run the native and resource examples using that issuer's supported token verification mode. See `examples/native/README.md` and `examples/resource/README.md` in the checkout.
