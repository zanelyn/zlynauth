/* Browser forms for disposable users. oidc-provider owns the OAuth protocol and state. */

function page(res, form) {
  res.writeHead(200, {
    "Cache-Control": "no-store",
    "Content-Type": "text/html; charset=utf-8",
    "Referrer-Policy": "no-referrer",
  });
  res.end(
    '<!doctype html><html lang="en"><meta charset="utf-8"><title>Test sign-in</title>' +
      form,
  );
}

async function fields(req) {
  let data = "";
  for await (const chunk of req.setEncoding("utf8")) {
    data += chunk;
    if (data.length > 4096) throw new Error();
  }
  return new URLSearchParams(data);
}

export async function interact(provider, users, req, res) {
  const url = new URL(req.url, "https://fixture");
  const { uid, prompt, params, session, grantId } =
    await provider.interactionDetails(req, res);
  const path = "/interaction/" + encodeURIComponent(uid);
  if (url.pathname !== path || !["GET", "POST"].includes(req.method))
    throw new Error();
  const selectAccount = prompt.name === "select_account";

  if (req.method === "GET") {
    if (selectAccount && !url.searchParams.has("other")) {
      page(
        res,
        '<h1>Choose an account</h1><a id="other-account" href="?other">Use another account</a>' +
          '<form method="post"><button name="action" value="deny">Cancel</button></form>',
      );
    } else if (prompt.name === "login" || selectAccount) {
      page(
        res,
        '<h1>Sign in to the provider</h1><form id="password-form" method="post">' +
          '<label>Username <input id="username" name="username" required></label>' +
          '<label>Password <input id="password" name="password" type="password" required></label>' +
          '<button name="action" value="login" type="submit">Sign in</button></form>',
      );
    } else if (prompt.name === "consent") {
      const catalogScope = params.scope.split(" ").includes("catalog:read")
        ? "<p>catalog:read</p>"
        : "";
      page(
        res,
        "<h1>Allow access?</h1>" +
          catalogScope +
          '<form method="post">' +
          '<button id="approve" name="action" value="approve">Continue</button> ' +
          '<button id="reject" name="action" value="deny">Deny</button></form>',
      );
    } else {
      throw new Error();
    }
    return;
  }

  const form = await fields(req);
  switch (form.get("action")) {
    case "deny":
      await provider.interactionFinished(
        req,
        res,
        { error: "access_denied" },
        { mergeWithLastSubmission: false },
      );
      return;
    case "login": {
      const user = users.get(form.get("username"));
      if (
        (!selectAccount && prompt.name !== "login") ||
        !user ||
        user.password !== form.get("password")
      ) {
        throw new Error();
      }
      const result = { login: { accountId: user.subject } };
      if (selectAccount) result.select_account = {};
      await provider.interactionFinished(req, res, result, {
        mergeWithLastSubmission: false,
      });
      return;
    }
    case "approve": {
      if (prompt.name !== "consent") throw new Error();
      const grant = grantId
        ? await provider.Grant.find(grantId)
        : new provider.Grant({
            accountId: session.accountId,
            clientId: params.client_id,
          });
      if (prompt.details.missingOIDCScope)
        grant.addOIDCScope(prompt.details.missingOIDCScope.join(" "));
      for (const [resource, scopes] of Object.entries(
        prompt.details.missingResourceScopes || {},
      )) {
        if (params.client_id === "device-probe" && scopes.includes("catalog:write")) {
          grant.addResourceScope(resource, scopes.filter((scope) => scope !== "catalog:write").join(" "));
          grant.rejectResourceScope(resource, "catalog:write");
        } else {
          grant.addResourceScope(resource, scopes.join(" "));
        }
      }
      await provider.interactionFinished(
        req,
        res,
        { consent: { grantId: await grant.save() } },
        { mergeWithLastSubmission: true },
      );
      return;
    }
    default:
      throw new Error();
  }
}
