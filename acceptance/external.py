"""Exercise the Web example with a pre-registered, already running issuer."""

import contextlib
import json
import os
import re
import tempfile
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

from cryptography import x509
from playwright.sync_api import expect, sync_playwright

from browser_flows import sign_in, sign_out, unsigned
from support import (
    build_example,
    environment,
    launch_browser,
    public_key_pin,
    running_web,
)


def settings():
    required = (
        "APP_ORIGIN",
        "APP_TLS_CERT",
        "APP_TLS_KEY",
        "APP_ACCOUNTS_JSON",
        "OIDC_ISSUER",
        "OIDC_CLIENT_ID",
        "OIDC_CLIENT_SECRET",
    )
    missing = [key for key in required if not os.environ.get(key)]
    if missing:
        raise SystemExit("External mode requires " + ", ".join(missing))

    env = {**environment(), **{key: os.environ[key] for key in required}}
    for key in (
        "OIDC_AUTH_METHOD",
        "OIDC_CA_FILE",
        "OIDC_LOGOUT_METHOD",
        "OIDC_POST_LOGOUT_REDIRECT_URI",
        "OIDC_REQUIRE_BACKCHANNEL_LOGOUT_SESSION_ID",
    ):
        if os.environ.get(key):
            env[key] = os.environ[key]
    for key in ("APP_TLS_CERT", "APP_TLS_KEY", "OIDC_CA_FILE"):
        if key in env:
            env[key] = str(Path(env[key]).resolve(strict=True))
    return env


def external_flow(args):
    env = settings()
    origin = urlsplit(env["APP_ORIGIN"])
    if (
        origin.scheme != "https"
        or origin.hostname not in ("localhost", "127.0.0.1")
        or origin.netloc
        != origin.hostname + (f":{origin.port}" if origin.port is not None else "")
        or env["APP_ORIGIN"] != origin.geturl()
        or origin.path
        or origin.query
        or origin.fragment
    ):
        raise SystemExit(
            "Set APP_ORIGIN to the loopback HTTPS origin registered with the issuer."
        )
    accounts = json.loads(env["APP_ACCOUNTS_JSON"]).get(env["OIDC_ISSUER"])
    if not isinstance(accounts, dict) or not accounts:
        raise SystemExit(
            "Add the external issuer and its subject mapping to APP_ACCOUNTS_JSON."
        )
    cert = x509.load_pem_x509_certificate(Path(env["APP_TLS_CERT"]).read_bytes())

    with (
        tempfile.TemporaryDirectory(prefix="zlynauth-external-") as directory,
        contextlib.ExitStack() as stack,
    ):
        work = Path(directory)
        app = build_example(work, env, "web")
        stack.enter_context(running_web(app, work, env))
        playwright = stack.enter_context(sync_playwright())
        browser = launch_browser(
            stack, playwright, args.chrome, public_key_pin(cert), headless=False
        )
        page = browser.new_page()
        page.goto(origin.geturl())
        print(
            "Finish signing in and consenting in the browser within five minutes.",
            flush=True,
        )
        with page.expect_request(
            lambda req: req.is_navigation_request()
            and "code_challenge" in parse_qs(urlsplit(req.url).query)
        ) as navigation:
            sign_in(page)
        query = parse_qs(urlsplit(navigation.value.url).query)
        assert query["redirect_uri"] == [origin.geturl() + "/callback"]
        assert query["code_challenge_method"] == ["S256"]
        account = page.get_by_text(re.compile(r"^Local account: .+"))
        expect(account).to_be_visible(timeout=300_000)
        assert account.inner_text().removeprefix("Local account: ") in accounts.values()
        sign_out(page)
        unsigned(page)
    print(
        "PASS External issuer sign-in, callback registration, PKCE S256, and local sign-out.",
        flush=True,
    )
