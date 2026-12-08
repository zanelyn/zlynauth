# Choose a signing algorithm

A Web client registers one ID token algorithm with its OpenID Provider. A resource server accepts the access token algorithms its issuer uses for that resource. Configure these independently. The OP's ID token metadata describes ID tokens. [Web registration](web-sign-in.md#registration-and-discovery) · [RFC 9068](https://www.rfc-editor.org/rfc/rfc9068.html#section-4)

| Family | Supported JOSE values | Deployment considerations |
| --- | --- | --- |
| RSA PKCS#1 v1.5 | RS256, RS384, RS512 | RS256 is the OIDC and RFC 9068 interoperability baseline. It is the Web registration default. |
| ECDSA | ES256, ES384, ES512 | Choose ES256 when issuer, verifier and key management support P-256. ES384 uses P-384, ES512 uses P-521. |
| RSA-PSS | PS256, PS384, PS512 | Choose PSS when the issuer and deployment support JOSE's salt length, equal to the digest size. Use a dedicated RSA signing key for the selected algorithm. |
| Ed25519 | Ed25519 | Use the fully specified RFC 9864 algorithm name with an OKP Ed25519 public key. The legacy name `EdDSA` is rejected. [RFC 9864 Section 2.2](https://www.rfc-editor.org/rfc/rfc9864.html#section-2.2) |

Use constants such as `zlynauth.ES256`. For a resource with an ES256-only issuer, set `AccessTokenSigningAlgorithms: []zlynauth.SigningAlgorithm{zlynauth.ES256}` in `resource.IssuerConfig`. A nil slice accepts all ten algorithms in the table in JWKS mode. An empty list, a duplicate or an unsupported algorithm fails initialization. Introspection registrations omit this field. The order of a list has no effect on what an issuer signs. Resource JWTs must carry the protected type `at+jwt` or `application/at+jwt`. The resource example is in `examples/resource/README.md` in the checkout.

The complete compact JWT can contain up to 64 KiB, including its signature. The decoded protected header can contain up to 4 KiB. The verifier takes keys from the discovered JWKS and rejects protected header parameters named `jwk` or `jku`, or beginning with `x5`.

### Publishing keys

Publish the public verification key at the issuer's discovered HTTPS JWKS endpoint. Give each signing key one algorithm and a distinct rotation ID. Set `use` to `sig` and include `verify` if publishing `key_ops`. A declared `alg` must match the token header. RSA verification accepts moduli from 2048 through 8192 bits. An RSA key omitting `alg` can verify RS256 only. EC keys have one accepted algorithm per curve. An OKP Ed25519 public key with no algorithm is bound to Ed25519. Publish canonical unpadded base64url values, using minimal unsigned integers for RSA and fixed widths for EC and Ed25519. Conflicting algorithm assignments to the same key material make that material unusable. Publishing a matching encryption-only alias without `alg` also excludes the material from verification. [JWK parameters](https://www.rfc-editor.org/rfc/rfc7517.html#section-4) · [Algorithm verification](https://www.rfc-editor.org/rfc/rfc8725.html#section-3.1)

An Ed25519 JWK must encode a canonical curve point. The verifier excludes pure small-order points when importing the set; mixed-order points may still pass import checks. For an Ed25519 ID token with `at_hash`, hash the ASCII access token with SHA-512 and encode the first 32 digest bytes as unpadded base64url.

When publishing `x5c`, use standard Base64 for each DER certificate. The leaf public key must match the JWK. For each adjacent pair, the raw DER encodings of the child's issuer name and the parent's subject name must match byte for byte. The child's signature must verify with the parent's key. If the leaf specifies key usage, token verification requires digital signature usage. A consistent JWK with an encryption-only leaf still binds its public key to its declared algorithm. A supplied `x5t` or `x5t#S256` must match the corresponding digest of the leaf DER. Without `x5c`, the verifier can check only the encoding and length of the thumbprint. It trusts the discovered HTTPS JWKS endpoint and does not fetch `x5u`, build a CA chain, or check certificate expiry.

For a Web ID Token, Logout Token or signed UserInfo response, include a protected `kid` whenever the issuer publishes more than one entry in its JWK Set. The verifier accepts at most 256 published entries. All entries count, including keys used for another algorithm or purpose. Back-channel logout uses the registration's ID Token signing algorithm. For a resource access token, `kid` may be omitted if the verifier can identify exactly one eligible public key. [OIDC Core signing rules](https://openid.net/specs/openid-connect-core-1_0.html#Signing)

### Rotating or withdrawing keys

Up to 64 callers can wait for one JWKS refresh. When all slots are in use, the cache reports that keys are unavailable to further callers that need the refresh. Verification with fresh cached keys continues normally.

For routine rotation, publish both keys with distinct IDs, allow verifiers to discover the new key, then start signing with it. Retain the old verification key until the last token signed with it expires. For a resource algorithm change, deploy a verifier that accepts both algorithms during that interval, then remove the old algorithm. A Web registration uses one ID token algorithm at a time. Coordinate the OP registration and application rollout, or stage a separate client registration while the previous registration finishes pending sign-ins.

If a signing key is compromised:

1. Stop admitting requests through objects that still trust the compromised key. Remove the key at the issuer and publish the replacement. Check the discovered JWKS URL through each deployment's actual network path, including any CDN or caching proxy. Confirm the retired public key material is absent and the replacement key is visible. Each time a verifier receives a key set, it caches it locally for five minutes regardless of the JWKS response's `Cache-Control` or `Age` headers. A distribution cache can still return an older copy.
2. On each resource server using JWKS, call `resource.Discover` and rebuild every `Verifier` from the new `Issuer`. On each Web backend, call `web.New` with the current registration. For a shared transaction store, use the client returned by `fresh.WithTransactionStore(store, generation)`. Reuse the registration and generation only when pending sign-ins are still trusted. To withdraw that trust, [fence the old generation](web-sign-in.md#shared-pending-transactions) and bind the replacement to a fresh generation.
3. Both constructors fetch verification keys on demand. Complete a sign-in and verify a newly issued resource token through the replacement objects before restoring their traffic. For a multi-instance Web deployment, start the sign-in on one instance and finish it on another. Retire the old objects and apply the application's revocation policy to existing sessions and credentials.

[Ed25519 browser acceptance](../acceptance/README.md#browser-acceptance)
