# Acceptance

## Independent Go consumers

To test a committed checkout before publication, run `python acceptance/consumer.py --revision HEAD`. The runner archives the module and its examples from the same Git object in a temporary clone. Only versioned Git attributes apply, including when the source is a linked worktree. The runner serves the module zip from a temporary file proxy and verifies all three example roles with a separate module cache. Public dependencies use the configured Go proxy. Run the Python acceptance commands with assertions enabled.

Run `python acceptance/consumer.py v0.2.0` to verify the first public release. Each online run starts with an empty temporary module cache. All three consumers run `go mod verify`, build and test with `GOWORK=off`, and print the module checksum.

1. Before release, set `GOPROXY` to the candidate proxy. It must serve the candidate and its dependencies. For an unpublished candidate, scope `GONOSUMDB=github.com/zanelyn/zlynauth` to this run. Record the checksum under the exact version you tested.
2. After publication, run the same command with `GOPROXY` set to the single proxy your consumers will use. Use `GOSUMDB=sum.golang.org` and `GONOSUMDB=none` so the candidate exemption cannot carry over. Compare checksums for the same module path and version.

For an offline recheck, run `python acceptance/consumer.py --offline v0.2.0` with an installed Go toolchain and a module cache already populated with that version and its dependencies. This checks the cached copy. Release availability requires the online check above. Keep example test fixtures in each module's `testdata/` directory.

## Browser acceptance

The browser runners start the pinned open-source `oidc-provider` locally with disposable registrations and HTTPS. The Web runner uses two separately configured issuers with one application binary. It verifies that local sign-out and cancelling provider sign-out preserve SSO. Confirming provider sign-out via GET or form POST requires fresh credentials and preserves the other browser's app and provider sessions. The second issuer exercises local sign-out when discovery omits the end-session endpoint.

The catalog runner authorizes a native client, discovers the protected API and checks that the issuer returns HTTP 200 to the revocation request. It also runs the catalog in both JWKS and authenticated introspection modes. In each mode real issuer tokens exercise the correct audience and scope (200), a different audience (401), and insufficient scope (403). Both runners build the consumer modules with `GOWORK=off`.

The Ed25519 runner registers a client for `Ed25519` ID tokens and signed UserInfo. The issuer publishes both an RSA key and an Ed25519 key. The runner checks both protected algorithms and requires the Web callback to return a name issued only in the signed UserInfo response. It presents the same provider-issued RFC 9068 `at+jwt` to three protected endpoints. The default and Ed25519-only resource policies must return 200. The RS256-only policy must return 401 with `invalid_token`.

The back-channel runner signs Alice into the Web example in two isolated browser contexts and Bob in a third. The browser signs out directly at the OP while the RP session is live. The OP posts its signed notification over HTTPS to the registered RP. With a session ID, only the matching Alice session closes. With a subject-only registration, both Alice sessions close. Bob stays signed in and all original RP cookies remain in the browsers. Re-delivering the same notification after Alice signs in again leaves her new session live.

The runner also builds the same example with its receipt capacity reduced to one using a temporary Go build overlay. It fills the store with a genuine OP notification, checks that the next notification returns 400 and preserves the target session, then retries the exact body after the first receipt expires. This check waits for the pinned OP's two-minute logout token lifetime.

The device runner starts the public CLI with `--device` and a registration with no redirect URIs. A separate browser enters the displayed user code, confirms it and grants consent. The OP observes `authorization_pending` before the CLI reads four books and revokes its bearer. A second public-API consumer receives two of its three requested scopes. It uses the same opaque bearer against two introspecting catalogs to check audience enforcement, refreshes with the granted scopes, narrows to a scope that cannot read books, and revokes. The runner checks 200, 401 and 403 at the catalogs and observes `active: false` at introspection after revocation. Separate runs exercise denial at the consent screen and an unapproved grant for which the OP returns `authorization_pending` before the client reports `expired`.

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

Pass `--chrome` to use installed Chrome. To test an already running issuer, register the Web example's exact callback and run `uv run --script acceptance/run.py --external` with the registration in the environment. Sign in and consent on the issuer's own screen. [Web setup and external provider](https://github.com/zanelyn/zlynauth/blob/v0.2.0/examples/web/README.md)

To try the catalog with an already running issuer, register and run the native and resource examples using that issuer's supported token verification mode. [Native client setup](https://github.com/zanelyn/zlynauth/blob/v0.2.0/examples/native/README.md) · [Catalog setup](https://github.com/zanelyn/zlynauth/blob/v0.2.0/examples/resource/README.md)
