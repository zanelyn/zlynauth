# Connect an external login provider

Feishu, WeCom, WeChat and GitHub offer user-facing authorization flows with provider-specific identity APIs. Deployments that expose a standard OpenID Connect issuer can use ZlynAuth directly. For other deployments, pick the integration boundary based on which applications need to share the identity.

## Several applications, a CLI or HTTP MCP

Configure an identity broker such as Keycloak to authenticate users through the upstream provider. Register the application against the broker. Its stable local identity key is the broker's exact issuer and OIDC subject. The broker owns the upstream registration, identity mapping, consent and account-linking rules. [Keycloak identity brokering](https://www.keycloak.org/docs/latest/server_admin/index.html#_identity_broker)

Verify each enabled role before choosing the broker or its associated authorization server.

- **Web:** Discover the issuer over HTTPS. Register the confidential client, an exact redirect URI, PKCE S256 and the ID token signing algorithm. Exercise sign-in and verify the resulting subject. If the application offers provider logout, register its fixed return URI and test whether the broker also signs out of the upstream provider. An upstream browser session can survive logout at the broker.
- **Native:** Register a public client that can use the system browser, a loopback redirect with an ephemeral port, PKCE S256 and the target resource. Check refresh and revocation if the application needs them.
- **Resource:** Request the API's own audience and scopes. Verify that the issuer produces an RFC 9068 access token for that audience or provides an authenticated introspection registration scoped to that resource. Keep the upstream provider's API token at its intended recipient.
- **HTTP MCP:** Publish protected resource metadata and a Bearer challenge identifying the resource. Exercise discovery, authorization against the selected server, and an actual tool call with the expected audience and scope. Confirm an access token for a different resource is rejected. [MCP authorization server discovery](https://modelcontextprotocol.io/specification/2026-07-28/basic/authorization/authorization-server-discovery) · [OAuth resource indicators](https://www.rfc-editor.org/rfc/rfc8707.html)

## One application integrating directly

When several OIDC issuers omit `iss` from the authorization response, register a distinct redirect URI with each issuer. Bind each exact callback route to that issuer's `web.Client`. [Two-route example](web-sign-in.md#browser-interaction-and-callback)

The host can use `golang.org/x/oauth2` or the vendor's SDK to exchange a code and fetch the authenticated user's identity. Store the vendor secret on the server. Use a fixed callback and trusted endpoints for each registration. Keep each login attempt separate: generate unpredictable state, bind it to the initiating browser and intended provider, expire it, and consume it atomically. Use PKCE S256 where the provider supports it. Rotate the application's server-side session after a successful login. [OAuth security best current practice](https://www.rfc-editor.org/rfc/rfc9700.html#section-2.1)

Scope external IDs to the system that issued them. Read them from the provider's authenticated response. Store a separate application account ID so a person can later attach another verified login.

| Upstream | Example external identity key |
| --- | --- |
| Feishu / Lark | Pair `open_id` with the app registration. `union_id` spans apps of the same developer within its documented scope. A `tenant_key` identifies an organization. [User identification concepts](https://open.feishu.cn/document/platform-overveiw/basic-concepts/user-identity-introduction/introduction) |
| WeCom | Pair the member identifier with its corporation and registration context. A service-provider integration receiving a scoped identifier such as `open_userid` must retain that namespace when mapping the member. [WeCom user identity](https://developer.work.weixin.qq.com/document/path/91022) |
| WeChat | Pair the returned OpenID with the AppID. Use UnionID for cross-app association only when the platform actually returns it and both apps belong to its documented Open Platform account scope. [Website application login](https://developers.weixin.qq.com/doc/oplatform/Website_App/WeChat_Login/Wechat_Login.html) |
| GitHub | Pair the GitHub instance with the authenticated user's durable numeric `id`. The username `login` can change. Treat Enterprise Server installations as separate namespaces. [GitHub user API](https://docs.github.com/en/rest/users/users) |

Before moving to a broker, verify a new binding to the existing account, for example by asking the signed-in user to reauthenticate and link the broker identity. Use the resulting issuer and subject for future sessions. Display names, usernames and matching email addresses alone do not establish account ownership.
