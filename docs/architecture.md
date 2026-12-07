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
| Public roles | Web returns the verified identity, OP session ID and tab destination, prepares browser logout and verifies back-channel notifications. Native obtains credentials through browser or device authorization, refreshes them and requests revocation. Resource verifies a bearer for one audience and constructs metadata and challenges. | Applications own account binding, atomic session invalidation and replay receipts, route selection, permissions, durable state, the user interface and credential storage. |
| Internal mechanisms | `internal/oauthhttp` owns OAuth wire rules, token time checks and bounded HTTPS requests. `internal/jwks` verifies signatures with issuer keys and coalesces key lookups. `internal/oidc` discovers the Web provider, exchanges the code and validates the signed identity claims against the client registration and login attempt. | Internal packages cannot import public roles. Native uses OAuth without JOSE dependencies. Examples consume the public API. Engineering checks live in their own module and depend on `github.com/zanelyn/go-foundation`. |

## Public roles and storage

The root holds only shared primitives with standard-library dependencies. The HTTP surface uses net/http. TransactionStore persists versioned opaque bytes with an explicit expiry. Applications provide atomic save and consume operations.

Keep credentials, signing keys, tokens, authorization codes, transaction secrets, and sensitive input out of errors, logs, and examples. Review serialization and request tracing as well. A transaction store may persist the server-side material required to complete sign-in, including the nonce and PKCE verifier. Protect that material, keep it only for the transaction lifetime, and persist only digests of state and browser binding.
- The public contract defines atomic behavior. The storage adapter owns its transaction boundaries and keeps driver transaction types private. Keep external I/O, including discovery, token exchange, and key retrieval, outside storage transactions. Preserve single-use consumption and leave the legitimate transaction available when the browser binding fails.

Read the [Web contract](web-sign-in.md) and [sign-in decision](project/decisions/application-sign-in.md). Exercise the clients through the [standalone acceptance runners](../acceptance/README.md).

## Releases

The [shared release rules](development/git.md#releases) govern versioning and publication. The production API is one Go module. The examples and engineering module each resolve their own build dependencies, keeping `github.com/zanelyn/go-foundation` out of the production module graph. Add a public integration module only after identifying a consumer, the dependency cost it removes and its release owner.

Inspect the candidate module archive. The small files in `acceptance/` ship with the source. Compiling a production package never runs its browser or Node fixtures. Record the candidate version and its Go module checksum. After publication, verify the release from the intended distribution proxy with a fresh module cache and the checksum policy used by consumers. Compare the recorded checksums when both runs use the same version. Follow the [independent consumer checks](../acceptance/README.md#independent-go-consumers) for proxy settings and commands.

Pull requests and main-branch builds consume a module zip produced from the checkout's Git revision. The [CI workflow](../.github/workflows/ci.yml) runs the Ubuntu quality gate and external consumer checks alongside native Windows and macOS foundation, formatting, and module tests.
