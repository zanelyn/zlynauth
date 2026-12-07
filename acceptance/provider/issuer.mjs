/* Loopback-only configuration for the pinned oidc-provider acceptance fixture. */
import { randomBytes } from "node:crypto";
import { readFileSync } from "node:fs";
import https from "node:https";
import { decodeJwt, exportJWK, generateKeyPair } from "jose";
import { errors, interactionPolicy, Provider } from "oidc-provider";
import { ed25519Provider } from "./ed25519.mjs";
import { logoutDelivery } from "./backchannel.mjs";
import { deviceProvider } from "./device.mjs";
import { interact } from "./interactions.mjs";

const env = process.env;
const mode = process.argv[2];
const tls = {
  cert: readFileSync(env.APP_TLS_CERT),
  key: readFileSync(env.APP_TLS_KEY),
};
const routes = {
  jwks: "/keys",
  token: "/oauth/token",
  end_session: "/oauth/logout",
  introspection: "/oauth/introspect",
  revocation: "/oauth/revoke",
};

function event(payload) {
  console.log("fixture", JSON.stringify(payload));
}

async function signingKey(alg) {
  const { privateKey } = await generateKeyPair(alg, { extractable: true });
  return { ...(await exportJWK(privateKey)), alg, use: "sig" };
}

function browserProvider(issuer, jwks, users) {
  const catalog = env.RESOURCE_URI;
  const signedCatalog = env.FIXTURE_JWT_URI;
  const isCatalog = mode === "catalog";
  const backchannel = mode === "backchannel";
  const policy = interactionPolicy.base();
  const { Prompt, Check } = interactionPolicy;
  if (mode === "primary") {
    policy.add(new Prompt({ name: "select_account", requestable: true }), 0);
    policy
      .get("consent")
      .checks.add(
        new Check(
          "fixture_consent",
          "The fixture asks for consent every time",
          ({ oidc }) =>
            oidc.result?.consent
              ? Check.NO_NEED_TO_PROMPT
              : Check.REQUEST_PROMPT,
        ),
      );
  }
  const clients = isCatalog
    ? [
        {
          client_id: "catalog-reader",
          application_type: "native",
          redirect_uris: [
            "http://127.0.0.1/callback/catalog",
            "http://[::1]/callback/catalog",
          ],
          grant_types: ["authorization_code"],
          response_types: ["code"],
          token_endpoint_auth_method: "none",
        },
        {
          client_id: "catalog-check",
          client_secret: env.FIXTURE_CHECK_SECRET,
          grant_types: ["client_credentials"],
          response_types: [],
          redirect_uris: [],
          token_endpoint_auth_method: "client_secret_basic",
        },
        {
          client_id: "catalog-service",
          client_secret: env.RESOURCE_CLIENT_SECRET,
          grant_types: [],
          response_types: [],
          redirect_uris: [],
          token_endpoint_auth_method: "client_secret_basic",
        },
      ]
    : [
        {
          client_id: env.OIDC_CLIENT_ID,
          client_secret: env.OIDC_CLIENT_SECRET,
          redirect_uris: [env.APP_ORIGIN + "/callback"],
          ...(mode === "primary" && {
            post_logout_redirect_uris: [env.APP_ORIGIN + "/logged-out"],
          }),
          grant_types: ["authorization_code"],
          response_types: ["code"],
          token_endpoint_auth_method: "client_secret_basic",
          ...(backchannel && {
            backchannel_logout_uri: env.APP_ORIGIN + "/backchannel-logout",
            backchannel_logout_session_required: env.OIDC_REQUIRE_BACKCHANNEL_LOGOUT_SESSION_ID === "true",
          }),
        },
      ];
  const prefix = "fixture_" + randomBytes(8).toString("hex");
  const provider = new Provider(issuer, {
    jwks,
    clients,
    routes,
    ...(isCatalog && {
      discovery: { revocation_endpoint_auth_methods_supported: ["none"] },
    }),
    ...(backchannel && { fetch: logoutDelivery(env.APP_ORIGIN, event) }),
    interactions: { policy },
    pkce: { required: () => true },
    enableHttpPostMethods: mode === "primary",
    cookies: {
      keys: [randomBytes(32).toString("hex")],
      // Accept the browser's cross-site form POST in the logout acceptance.
      ...(mode === "primary" && { long: { sameSite: "none", secure: true } }),
      names: {
        session: prefix + "_session",
        interaction: prefix + "_interaction",
        resume: prefix + "_resume",
      },
    },
    features: {
      devInteractions: { enabled: false },
      rpInitiatedLogout: { enabled: mode === "primary" || backchannel },
      backchannelLogout: { enabled: backchannel },
      clientCredentials: { enabled: isCatalog },
      introspection: {
        enabled: isCatalog,
        allowedPolicy: (_ctx, client, token) =>
          client.clientId === "catalog-service" &&
          (token.aud === catalog ||
            // The fixture lets this service see an active, other-audience
            // check token so the service itself must enforce its audience.
            (token.clientId === "catalog-check" && token.aud === catalog + "/other")),
      },
      revocation: { enabled: isCatalog },
      resourceIndicators: {
        getResourceServerInfo(_ctx, resource, client) {
          if (
            isCatalog &&
            resource === catalog &&
            client.clientId === "catalog-reader"
          ) {
            return { scope: "catalog:read", accessTokenFormat: "opaque" };
          }
          if (isCatalog && client.clientId === "catalog-check") {
            for (const [uri, format] of [[catalog, "opaque"], [signedCatalog, "jwt"]]) {
              if (resource === uri || resource === uri + "/other")
                return { scope: "catalog:read catalog:list", accessTokenFormat: format };
            }
          }
          throw new errors.InvalidTarget();
        },
      },
    },
    findAccount: async (_ctx, sub) =>
      Array.from(users.values()).some((user) => user.subject === sub)
        ? { accountId: sub, claims: () => ({ sub }) }
        : undefined,
  });
  if (mode === "secondary") {
    provider.on("grant.success", (ctx) => {
      const claims = decodeJwt(ctx.body.id_token);
      event({
        optionalClaims: ["name", "email", "picture"].filter(
          (key) => key in claims,
        ),
      });
    });
  }
  if (backchannel) {
    const seen = new Set();
    provider.on("grant.success", (ctx) => {
      const { sid } = decodeJwt(ctx.body.id_token);
      event({ uniqueSID: typeof sid === "string" && sid.length > 0 && !seen.has(sid) });
      if (sid) seen.add(sid);
    });
  }
  return provider;
}

function providerHandler(issuer, jwks) {
  const users = new Map(Object.entries(JSON.parse(env.FIXTURE_USERS)));
  const provider = mode === "ed25519"
    ? ed25519Provider(issuer, jwks, users, routes, event)
    : mode === "device"
    ? deviceProvider(issuer, jwks, users, routes, event)
    : browserProvider(issuer, jwks, users);
  const protocol = provider.callback();
  return (req, res) => {
    if (req.url.startsWith("/interaction/")) {
      interact(provider, users, req, res).catch(() => {
        res.writeHead(400, { "Content-Type": "text/plain" });
        res.end("The sign-in interaction could not continue");
      });
    } else {
      protocol(req, res);
    }
  };
}

const algorithms = mode === "ed25519" ? ["RS256", "Ed25519"] : ["RS256"];
const jwks = { keys: await Promise.all(algorithms.map(signingKey)) };
const server = https.createServer(tls);
await new Promise((resolve, reject) =>
  server.once("error", reject).listen(0, "127.0.0.1", resolve),
);
const issuer = "https://127.0.0.1:" + server.address().port;
const handler = providerHandler(issuer, jwks);
const catalogRequests = [routes.token, routes.introspection, routes.revocation];
const discoveryRequests = ["/.well-known/openid-configuration", routes.jwks];
server.on("request", (req, res) => {
  const path = new URL(req.url, issuer).pathname;
  const catalogRequest =
    mode === "catalog" &&
    req.method === "POST" && catalogRequests.includes(path);
  const discoveryRequest =
    mode === "secondary" &&
    req.method === "GET" &&
    discoveryRequests.includes(path);
  if (catalogRequest || discoveryRequest) {
    res.on("finish", () => event({ endpoint: path, status: res.statusCode }));
  }
  handler(req, res);
});
event({ issuer });
