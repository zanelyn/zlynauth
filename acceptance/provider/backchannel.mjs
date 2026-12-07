import { createInterface } from "node:readline";
import { decodeJwt } from "jose";

// oidc-provider generates and signs each notification. Deliver only to this
// run's registered TLS listener. The parent may retry its last exact request.
export function logoutDelivery(origin, event) {
  if (!/^https:\/\/localhost:\d+$/.test(origin)) throw new Error("unexpected local RP");
  const endpoint = origin + "/backchannel-logout";
  let last;
  const post = (body) => fetch(endpoint, {
    method: "POST",
    headers: { "Content-Type": "application/x-www-form-urlencoded" },
    body, redirect: "error", signal: AbortSignal.timeout(5000),
  });
  createInterface({ input: process.stdin }).on("line", async (command) => {
    if (command !== "retry" || !last) throw new Error("invalid retry");
    const response = await post(last);
    event({ retry: response.status });
    await response.body?.cancel();
  });
  return async (url, options) => {
    if (url !== endpoint || options.method !== "POST") throw new Error("unexpected destination");
    last = options.body.toString();
    const claims = decodeJwt(options.body.get("logout_token"));
    const response = await post(last);
    event({
      delivery: response.status, sub: typeof claims.sub === "string", sid: typeof claims.sid === "string",
      issued: claims.iat, expires: claims.exp,
    });
    return response;
  };
}
