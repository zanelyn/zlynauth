import { randomBytes } from "node:crypto";
import { decodeJwt, decodeProtectedHeader } from "jose";
import { errors, Provider } from "oidc-provider";

export function ed25519Provider(issuer, jwks, users, routes, event) {
  const env = process.env;
  const provider = new Provider(issuer, {
    jwks,
    routes,
    cookies: { keys: [randomBytes(32).toString("hex")] },
    clients: [{
      client_id: env.OIDC_CLIENT_ID,
      client_secret: env.OIDC_CLIENT_SECRET,
      redirect_uris: [env.APP_ORIGIN + "/callback"],
      grant_types: ["authorization_code", "client_credentials"],
      id_token_signed_response_alg: "Ed25519",
      userinfo_signed_response_alg: "Ed25519",
      token_endpoint_auth_method: "client_secret_basic",
    }],
    claims: { openid: ["sub"], profile: ["name"] },
    pkce: { required: () => true },
    features: {
      devInteractions: { enabled: false },
      jwtUserinfo: { enabled: true },
      clientCredentials: { enabled: true },
      resourceIndicators: {
        getResourceServerInfo(_ctx, uri) {
          if (uri !== env.RESOURCE_URI) throw new errors.InvalidTarget();
          return {
            scope: "catalog:read",
            accessTokenFormat: "jwt",
            jwt: { sign: { alg: "Ed25519" } },
          };
        },
      },
    },
    findAccount(_ctx, sub) {
      if (sub !== users.get("reader").subject) return undefined;
      return {
        accountId: sub,
        claims: (use) => use === "userinfo" ? { sub, name: env.FIXTURE_NAME } : { sub },
      };
    },
  });
  // Observe only the protocol metadata used in assertions. Tokens stay private.
  provider.use(async (ctx, next) => {
    await next();
    if (ctx.status !== 200) return;
    if (ctx.body?.id_token) {
      const token = ctx.body.id_token;
      event({ id: decodeProtectedHeader(token).alg, hasName: "name" in decodeJwt(token) });
    } else if (ctx.oidc?.route === "userinfo") {
      event({ userinfo: decodeProtectedHeader(ctx.body).alg, media: ctx.type });
    } else if (ctx.body?.access_token) {
      const { alg, typ } = decodeProtectedHeader(ctx.body.access_token);
      event({ access: alg, typ });
    }
  });
  return provider;
}
