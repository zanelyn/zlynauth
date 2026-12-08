# ZlynAuth architecture

Applications import the roles they perform. An API can verify a token without implementing browser sign-in. A native client can obtain credentials while choosing its own desktop integration.

```mermaid
flowchart TB
    App["Applications and independent examples"]
    App --> Web["web · confidential browser client"]
    App --> Native["native · public native client"]
    App --> Resource["resource · protected API or MCP"]
    Web --> OIDC["internal/oidc · OIDC code flow and identity validation"]
    OIDC --> HTTP["internal/oauthhttp · shared OAuth mechanics"]
    Web --> HTTP
    Native --> HTTP
    Resource --> HTTP
    OIDC & Resource --> JWKS["internal/jwks · shared signature checks and key cache"]
    JWKS --> HTTP
    Web --> Shared["zlynauth · Secret and SigningAlgorithm"]
    Native --> Shared
    Resource --> Shared
    OIDC & JWKS --> Shared
```

| Library layer | Owns | Consumer boundary |
| --- | --- | --- |
| Root | Credential representation, explicit access to plaintext and signing algorithm identifiers. The root imports only the standard library. | Import shared primitives directly from their owner. |
| Public roles | Web returns the verified identity, OP session ID and the application data for that tab, prepares browser logout and verifies back-channel notifications. Native obtains credentials through browser or device authorization, refreshes them and requests revocation. Resource verifies a bearer for one audience and constructs metadata and challenges. | Applications own account binding, atomic session invalidation and replay receipts, route selection, permissions, durable state, the user interface and credential storage. |
| Internal mechanisms | `internal/oauthhttp` owns OAuth wire rules, token time checks and bounded HTTPS requests. `internal/jwks` verifies signatures with issuer keys and coalesces key lookups. `internal/oidc` discovers the Web provider, exchanges the code and validates the signed identity claims against the client registration and login attempt. | Internal packages cannot import public roles. Native uses OAuth without JOSE dependencies. Examples consume the public API. Engineering checks live in their own module and depend on `github.com/zanelyn/go-foundation`. |

## Public roles and storage

The root holds only shared primitives with standard-library dependencies. The HTTP surface uses net/http. TransactionStore persists versioned opaque bytes with an explicit expiry. Applications provide atomic save and consume operations. During `Begin`, a Web client saves the transaction. The application can then set its response headers and cookies before calling `LoginRedirect.Redirect`. A successful callback returns the original `AppData` bytes, up to 1,024 bytes per sign-in. The v2 transaction namespace separates these pending attempts from v0.2.0 attempts.

Keep credentials, signing keys, tokens, authorization codes, transaction secrets, and sensitive input out of errors, logs, and examples. Review serialization and request tracing as well. A transaction store may persist the server-side material required to complete sign-in, including the nonce and PKCE verifier. Protect that material, keep it only for the transaction lifetime, and persist only digests of state and browser binding.
- The public contract defines atomic behavior. The storage adapter owns its transaction boundaries and keeps driver transaction types private. Keep external I/O, including discovery, token exchange, and key retrieval, outside storage transactions. Preserve single-use consumption and leave the legitimate transaction available when the browser binding fails.

Read the [Web contract](web-sign-in.md) and [sign-in decision](project/decisions/application-sign-in.md). Exercise the clients through the [standalone acceptance runners](../acceptance/README.md).

## Releases

v0.3.0 is the current release. The published v0.2.0 source and examples remain available at the [v0.2.0 tag](https://github.com/zanelyn/zlynauth/tree/v0.2.0).

The [shared release rules](development/git.md#releases) govern versioning and publication. The production API is one Go module. The examples and engineering module each resolve their own build dependencies, keeping `github.com/zanelyn/go-foundation` out of the production module graph. Add a public integration module only after identifying a consumer, the dependency cost it removes and its release owner.

Before releasing a candidate, run `task check`, `task test:race` and all five browser acceptance suites against the same source snapshot. The suites cover Web sign-in and logout (`run`), resource access (`catalog`), Ed25519 verification (`ed25519`), device authorization (`device`) and back-channel logout (`backchannel`). [Browser acceptance commands](../acceptance/README.md#run-the-browser-checks)

Inspect the candidate module archive and preflight the SDK with the examples from the same source snapshot. Run `python acceptance/consumer.py --revision <commit>` for a committed candidate, or pass a Git tree containing the intended changes before committing. The runner resolves a synthetic version and reports its checksum.

After publishing v0.3.0, run `python acceptance/consumer.py v0.3.0` from the v0.3.0 tag to verify the exact public module against its matching examples. For a historical release, use the runner and examples from that release's tag. Record the source revision, exact module version and checksum for each run. [Independent consumer checks](../acceptance/README.md#independent-go-consumers)

Pull requests and main-branch builds consume a module zip produced from the checkout's Git revision. The [CI workflow](../.github/workflows/ci.yml) runs the Ubuntu quality gate and external consumer checks alongside native Windows and macOS foundation, formatting, and module tests.
