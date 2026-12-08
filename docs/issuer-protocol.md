# Issuer metadata and HTTP responses

Discovery checks the exact configured issuer. HTTPS endpoint paths and queries must use RFC 3986 URI characters. Percent-encode other bytes, including non-ASCII text. Each capability list below, when present, must be a nonempty JSON array of strings. Only an omitted field receives its default. [Authorization server metadata](https://www.rfc-editor.org/rfc/rfc8414.html#section-2) · [OpenID Provider metadata](https://openid.net/specs/openid-connect-discovery-1_0.html#ProviderMetadata)

| Operation | Discovery requirement |
| --- | --- |
| Web or Native browser login | `response_types_supported` must explicitly include `code`, and `code_challenge_methods_supported` must explicitly include `S256`. |
| Pushed authorization requests | For browser login, `require_pushed_authorization_requests` must be omitted or the boolean `false`. The client rejects a provider requiring PAR before opening the authorization URL. |
| Signed authorization request objects | For Web or Native browser login, `require_signed_request_object` must be omitted or the boolean `false`. Discovery rejects a provider requiring signed request objects or advertising an authorization endpoint whose fixed query contains `request` or `request_uri`. [RFC 9101](https://www.rfc-editor.org/rfc/rfc9101.html#section-10.5) |
| Browser login grant and response mode | `grant_types_supported` must include `authorization_code` and defaults to `["authorization_code", "implicit"]` when omitted. `response_modes_supported` must include `query` and defaults to `["query", "fragment"]` when omitted. |
| Native refresh or device authorization | Explicitly list `refresh_token` or `urn:ietf:params:oauth:grant-type:device_code`, respectively, in `grant_types_supported`. Device authorization also requires an HTTPS `device_authorization_endpoint`. |
| Web token endpoint | `token_endpoint_auth_methods_supported` must allow the registered method. Omission permits `client_secret_basic`. A registration using `client_secret_post` requires an explicit listing. |
| Native token or revocation endpoint | Explicitly list `none` in `token_endpoint_auth_methods_supported` for token requests and in `revocation_endpoint_auth_methods_supported` for revocation. Each omitted list defaults to `client_secret_basic`. |
| Resource discovery | `resource.Discover` validates every advertised `jwks_uri` and `introspection_endpoint` in either mode. Each must be a valid HTTPS URL. An introspection URL must also leave `token`, `token_type_hint`, `client_id` and `client_secret` out of its query. The selected mode requires its endpoint. In introspection mode, an explicit `introspection_endpoint_auth_methods_supported` list must include `client_secret_basic`. Omission is accepted. |

The `error` value in a Web or Native browser callback or token error response must be nonempty and use printable ASCII bytes excluding double quotes and backslashes. Spaces are permitted. A supplied `error_description` follows the same character rules. A supplied `error_uri` must be an ASCII URI-reference and can be relative. A malformed error callback leaves the attempt available for a later valid callback. [RFC 6749](https://www.rfc-editor.org/rfc/rfc6749.html#appendix-A.7)

For native token and device authorization endpoints, HTTP 400 with an unambiguous JSON `invalid_scope` error returns `native.ErrInvalidScope`. A refresh caller keeps the stored grant and reviews the requested scopes. An error response whose `error_description` or `error_uri` is malformed returns `native.ErrInvalidResponse`, including when the code is `invalid_grant`. [OAuth error responses](https://www.rfc-editor.org/rfc/rfc6749.html#section-5.2) · [URI-reference syntax](https://www.rfc-editor.org/rfc/rfc3986.html#section-4.1)

For an HTTP 200 response with a required media type, send exactly one `Content-Type` header value. Valid media type parameters are accepted, for example `application/json; charset=utf-8`.

| HTTP 200 response | Accepted Content-Type |
| --- | --- |
| Discovery, token exchange (including refresh and device polling), device authorization, introspection, or unsigned UserInfo | `application/json` |
| JWKS | `application/jwk-set+json` or `application/json` |
| UserInfo registered for signed responses | `application/jwt` |
| Revocation | Any or absent. The client ignores the response body. |
