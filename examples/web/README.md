# Web sign-in example

This standalone Go module uses the public `github.com/zanelyn/zlynauth/web` API. It reads the library
from the checkout through a local `replace` directive.

1. Register a confidential web client at a trusted HTTPS OIDC provider. Enable
   the authorization code flow with PKCE S256. Register
   `https://localhost:8443/callback` as its exact redirect URI.
2. Prepare a browser-trusted TLS certificate and private key for `localhost`.
   Set these environment variables and run the example from the repository root.

   ```powershell
   $env:OIDC_ISSUER = 'https://issuer.example'
   $env:OIDC_CLIENT_ID = 'example-web'
   $env:OIDC_CLIENT_SECRET = '<registered client secret>'
   $env:APP_ORIGIN = 'https://localhost:8443'
   $env:APP_TLS_CERT = (Resolve-Path 'path/to/localhost.pem').Path
   $env:APP_TLS_KEY = (Resolve-Path 'path/to/localhost-key.pem').Path
   $env:APP_ACCOUNTS_JSON = '{"https://issuer.example":{"<first OIDC subject>":"alice","<second OIDC subject>":"bob"}}'
   Set-Location examples/web
   go run .
   ```

   Use subjects issued to this OIDC client. The example uses the default `RS256`
   ID token signing algorithm unless configured otherwise in code. Set
   `OIDC_AUTH_METHOD` if the registration requires a specific token endpoint
   authentication method. For a development issuer with a private CA, set
   `OIDC_CA_FILE` to the absolute path of its PEM CA certificate (for example,
   `(Resolve-Path 'path/to/ca.pem').Path`). Your browser also needs to trust the
   issuer separately.

3. Open `https://localhost:8443` and sign in. The home page shows the local account
   mapped to the verified issuer and subject. If the token endpoint rejects the client
   registration, the app returns HTTP 500 and logs `oidc_client_authentication_rejected`.

## Sign in across tabs

While signed out, visit the home page so the tabs share a browser cookie. Open
`/projects` and `/settings` in separate tabs and start sign-in from each.
The first callback to complete creates the browser's session and returns to its
own page. A sibling tab can finish at its own destination if its callback sends
the newly issued cookie and the local account, issuer, client registration,
subject and OP session ID all match. It keeps the same cookie. Callbacks that
arrive before receiving the winner's cookie, or after another session change,
return HTTP 409. Start sign-in again from the intended page after a conflict.

If the provider supports **Switch account**, cancelling keeps the current session.
Successful sign-in replaces the browser's previous bearer, including when signing
in to the same account. A successful switch updates other tabs in the same browser.
Other browser profiles keep their own sessions.

If a response carrying a new session cookie is lost, start sign-in again in the
same browser. The fresh callback can replace the undelivered bearer. A browser
that still has a valid session cookie but has lost its browser binding can view
its account and sign out locally before starting a fresh sign-in. Sessions expire
after one hour. Unused new browser bindings expire after 15 minutes. The in-memory store
holds up to 4,096 browser records. When full, new browsers receive HTTP 503 until
a slot is released. Existing browsers can still sign in and rotate sessions.
Restarting the example clears its sessions and pending sign-ins.
To switch issuers, change the registration and configure that issuer's subject-to-account
mapping in `APP_ACCOUNTS_JSON`.

## Sign out

**Sign out of this app** ends the local session. If the provider advertises an
end-session endpoint, **Sign out of this app and provider** also takes the
browser to the provider after clearing the local session. The bundled test
provider asks for credentials on the next sign-in after a confirmed provider
logout. An identity broker may still have an active session at its upstream provider.

To return to the app, register `https://localhost:8443/logged-out` as an exact
post-logout redirect URI and set `OIDC_POST_LOGOUT_REDIRECT_URI` to that URL.
The default GET sends the client ID. Set `OIDC_LOGOUT_METHOD=POST` to keep the
verified ID token hint in the server-side session and send it in a form POST.
Check that the provider accepts cross-site POSTs with its cookie settings.
The example returns to a fixed page. Applications that correlate the return
can use browser-bound [logout state](../../docs/web-sign-in.md#local-and-provider-logout).

## Receive notifications from the OP

Register `APP_ORIGIN/backchannel-logout` as an HTTPS endpoint reachable by the OP.
Set `OIDC_REQUIRE_BACKCHANNEL_LOGOUT_SESSION_ID=true` and register
`backchannel_logout_session_required: true` to require session-scoped notifications.
The default also accepts subject-wide notifications.

After a matching notification, reloading with the original cookie shows the user
signed out. A new sign-in can succeed, and redelivery of that notification leaves
the new session active. The example returns 200 after committing the logout or
recognizing a replay. If its receipt store is full, it returns 400 so the OP can retry.
An application with persistent sessions must commit invalidation and the replay
receipt together. [Back-channel logout integration](../../docs/web-sign-in.md#receive-back-channel-logout)

## Run the two-provider browser check

From the repository root, follow the [browser check requirements](../../acceptance/README.md#run-the-browser-checks), then run:

```sh
uv run --script acceptance/run.py
```

Pass `--chrome` to use installed Chrome. The same Web binary signs in through
two issuers that assign Alice the same subject. The app maps her to a different
local account for each issuer. [Web sign-in acceptance record (简体中文)](../../docs/v0.2/web-sign-in.md)

## Check an already running provider

Use the registration and environment variables above. Register the exact
`APP_ORIGIN` followed by `/callback`, for example
`https://localhost:8443/callback`. Use a loopback HTTPS application origin
and map a subject that can sign in through this client.

From the repository root, run the check with those environment variables set.

```sh
uv run --script acceptance/run.py --external
```

The check opens a browser window and starts sign-in. Complete the provider's
sign-in and consent prompts. The runner checks PKCE S256, successful admission
to the mapped application account, and local sign-out. The runner trusts the
application's configured certificate for this browser session. For a
private issuer CA, set `OIDC_CA_FILE` and configure browser trust for the
issuer before running the check.
