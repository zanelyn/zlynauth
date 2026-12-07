# /// script
# requires-python = ">=3.11"
# dependencies = ["cryptography==51.0.0", "playwright==1.65.3"]
# ///
"""Verify Ed25519 Web and Resource interoperability with the pinned OpenID Provider."""

import argparse
import base64
import contextlib
import json
import os
import secrets
import ssl
import sys
import tempfile
from pathlib import Path
from urllib.error import HTTPError
from urllib.parse import urlencode
from urllib.request import (
    HTTPSHandler,
    ProxyHandler,
    Request,
    build_opener,
)

from playwright.sync_api import expect, sync_playwright

sys.dont_write_bytecode = True
from browser_flows import password
from processes import run_stage
from support import (
    NoRedirect,
    ROOT,
    environment,
    install_provider,
    launch_browser,
    mint_tls,
    read_json_response,
    report_failure,
    reserve_port,
    running_web,
    start_provider,
)


def check_resource(settings, issuer, read):
    catalog = settings["RESOURCE_URI"]
    basic = base64.b64encode(
        (settings["OIDC_CLIENT_ID"] + ":" + settings["OIDC_CLIENT_SECRET"]).encode()
    ).decode()
    opener = build_opener(
        ProxyHandler({}),
        NoRedirect(),
        HTTPSHandler(context=ssl.create_default_context(cafile=settings["APP_TLS_CERT"])),
    )
    token_url = issuer + "/oauth/token"
    request = Request(
        token_url,
        data=urlencode({
            "grant_type": "client_credentials", "resource": catalog, "scope": "catalog:read",
        }).encode(),
        headers={"Authorization": "Basic " + basic},
    )
    with opener.open(request, timeout=10) as response:
        token = read_json_response(response, token_url)["access_token"]
    assert read() == {"access": "Ed25519", "typ": "at+jwt"}
    for policy, status in (("default", 200), ("explicit", 200), ("excluded", 401)):
        url = catalog + "/" + policy
        request = Request(url, headers={"Authorization": "Bearer " + token})
        try:
            response = opener.open(request, timeout=10)
        except HTTPError as exc:
            response = exc
        with response:
            assert response.status == status and response.geturl() == url
            if policy == "excluded":
                assert response.headers["WWW-Authenticate"] == 'Bearer error="invalid_token"'
    print("PASS Ed25519 at+jwt returned 200 with nil and Ed25519-only policies, 401 invalid_token with RS256-only.")


def main():
    if not __debug__:
        raise SystemExit("Run acceptance with Python assertions enabled.")
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--chrome", action="store_true", help="use installed Google Chrome")
    args = parser.parse_args()
    with (
        tempfile.TemporaryDirectory(prefix="zlynauth-ed25519-") as directory,
        contextlib.ExitStack() as stack,
    ):
        work = Path(directory)
        env = environment()
        app = work / ("client.exe" if os.name == "nt" else "client")
        run_stage(
            "Build Ed25519 client",
            ["go", "build", "-o", app, "./acceptance/testdata/ed25519"],
            cwd=ROOT, env={**env, "GOFLAGS": " "},
        )
        fixture = install_provider(work, env)
        pin = mint_tls(work)
        user = {"subject": secrets.token_urlsafe(18), "password": secrets.token_urlsafe(32)}
        with reserve_port() as port:
            origin = f"https://localhost:{port}"
            settings = {
                **env,
                "APP_LISTEN": f"127.0.0.1:{port}",
                "APP_ORIGIN": origin,
                "APP_TLS_CERT": str(work / "cert.pem"),
                "APP_TLS_KEY": str(work / "key.pem"),
                "OIDC_CLIENT_ID": "interop-client",
                "OIDC_CLIENT_SECRET": secrets.token_urlsafe(32),
                "RESOURCE_URI": origin + "/catalog",
                "FIXTURE_NAME": secrets.token_urlsafe(18),
                "FIXTURE_SUBJECT": user["subject"],
            }
            issuer, read = start_provider(
                stack, fixture, settings, "ed25519", FIXTURE_USERS=json.dumps({"reader": user})
            )
        with running_web(app, work, {**settings, "OIDC_ISSUER": issuer}):
            playwright = stack.enter_context(sync_playwright())
            browser = launch_browser(stack, playwright, args.chrome, pin)
            page = browser.new_page()
            page.goto(origin + "/login")
            password(page, "reader", user["password"])
            page.locator("#approve").click()
            expect(page.get_by_text("Verified identity and UserInfo profile", exact=True)).to_be_visible()
            assert read() == {"id": "Ed25519", "hasName": False}
            assert read() == {"userinfo": "Ed25519", "media": "application/jwt"}
            print("PASS Ed25519 ID token and signed UserInfo returned the expected subject and UserInfo-only name.")
            check_resource(settings, issuer, read)


if __name__ == "__main__":
    sys.excepthook = report_failure
    main()
