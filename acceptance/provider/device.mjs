import { randomBytes } from "node:crypto";
import { errors, Provider } from "oidc-provider";

const deviceGrant = "urn:ietf:params:oauth:grant-type:device_code";

export function deviceProvider(issuer, jwks, users, routes, event) {
  const env = process.env;
  const catalog = env.RESOURCE_URI;
  const provider = new Provider(issuer, {
    jwks, routes,
    discovery: { revocation_endpoint_auth_methods_supported: ["none"] },
    cookies: { keys: [randomBytes(32).toString("hex")] },
    clients: [
      ...["device-reader", "device-probe", "expiring-device"].map((client_id) => ({
        client_id, application_type: "native",
        grant_types: [deviceGrant, "refresh_token"],
        response_types: [], redirect_uris: [], token_endpoint_auth_method: "none",
      })),
      {
        client_id: env.RESOURCE_CLIENT_ID, client_secret: env.RESOURCE_CLIENT_SECRET,
        grant_types: [], response_types: [], redirect_uris: [],
        token_endpoint_auth_method: "client_secret_basic",
      },
    ],
    ttl: { DeviceCode: (_ctx, _code, client) => client.clientId === "expiring-device" ? 7 : 120 },
    issueRefreshToken: (_ctx, client) => client.clientId === "device-probe",
    features: {
      devInteractions: { enabled: false },
      deviceFlow: { enabled: true },
      introspection: {
        enabled: true,
        allowedPolicy: (_ctx, client, token) =>
          client.clientId === env.RESOURCE_CLIENT_ID && token.aud === catalog,
      },
      revocation: { enabled: true },
      resourceIndicators: {
        getResourceServerInfo(_ctx, resource) {
          if (resource !== catalog) throw new errors.InvalidTarget();
          return { scope: "catalog:read catalog:list catalog:write", accessTokenFormat: "opaque" };
        },
      },
    },
    findAccount: async (_ctx, sub) =>
      Array.from(users.values()).some((user) => user.subject === sub)
        ? { accountId: sub, claims: () => ({ sub }) }
        : undefined,
  });
  provider.on("device_authorization.success", (ctx) => {
    const { resource, scope, redirect_uri } = ctx.oidc.params;
    event({ device: ctx.oidc.client.clientId, resource, scope, redirect: !!redirect_uri });
  });
  provider.on("grant.error", (_ctx, err) => event({ error: err.error }));
  provider.on("grant.success", (ctx) => event({
    grant: ctx.oidc.params.grant_type, requested: ctx.oidc.params.scope, granted: ctx.body.scope,
  }));
  provider.use(async (ctx, next) => {
    await next();
    if (ctx.path === routes.introspection)
      event({ introspection: ctx.status, active: ctx.body.active });
    else if (ctx.path === routes.revocation)
      event({ revocation: ctx.status });
  });
  return provider;
}
