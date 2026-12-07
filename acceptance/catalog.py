# /// script
# requires-python = ">=3.11"
# dependencies = ["cryptography==51.0.0", "playwright==1.65.3"]
# ///
"""Exercise the independent native and resource examples in Chromium."""

import argparse
import base64
import contextlib
import json
import os
import queue
import secrets
import ssl
import sys
import tempfile
import threading
from pathlib import Path
from unittest.mock import patch
from urllib.error import HTTPError
from urllib.parse import parse_qs, urlencode, urlsplit
from urllib.request import HTTPSHandler, ProxyHandler, Request, build_opener

from playwright.sync_api import expect, sync_playwright

sys.dont_write_bytecode = True
from browser_flows import password
from support import (
    NoRedirect,
    arguments,
    build_example,
    child,
    environment,
    install_provider,
    launch_browser,
    mint_tls,
    read_json_response,
    report_failure,
    reserve_port,
    start_provider,
    wait_ready,
)


def authorization(process):
    lines = queue.Queue()
    threading.Thread(
        target=lambda: lines.put(process.stdout.readline()), daemon=True
    ).start()
    line = lines.get(timeout=25)
    prefix = "Open this URL in your local browser: "
    assert line.startswith(prefix), "native example failed before opening the browser"
    return line.removeprefix(prefix).strip()


def check_metadata(catalog, issuer, opener):
    metadata_url = (
        catalog.removesuffix("/catalog")
        + "/.well-known/oauth-protected-resource/catalog"
    )
    # Chromium can abort a top-level navigation to an empty HTTP 401 response.
    try:
        with opener.open(catalog, timeout=10):
            raise AssertionError("the catalog accepted an unauthenticated request")
    except HTTPError as response:
        with response:
            assert response.code == 401 and response.geturl() == catalog
            challenge = response.headers["www-authenticate"]
    assert (
        challenge.startswith("Bearer ")
        and f'resource_metadata="{metadata_url}"' in challenge
    )
    assert 'scope="catalog:read"' in challenge
    with opener.open(metadata_url, timeout=10) as response:
        metadata = read_json_response(response, metadata_url)
    assert metadata["resource"] == catalog and metadata["authorization_servers"] == [
        issuer
    ]
    assert metadata["scopes_supported"] == ["catalog:read"] and metadata[
        "bearer_methods_supported"
    ] == ["header"]
    print(
        "PASS The catalog's Bearer challenge links to its protected resource metadata.",
        flush=True,
    )


def check_grants(catalog, issuer, opener, secret, mode):
    basic = base64.b64encode(("catalog-check:" + secret).encode()).decode()
    for audience, scope, status, error in (
        (catalog, "catalog:read", 200, None),
        (catalog + "/other", "catalog:read", 401, "invalid_token"),
        (catalog, "catalog:list", 403, "insufficient_scope"),
    ):
        request = Request(
            issuer + "/oauth/token",
            data=urlencode(
                {
                    "grant_type": "client_credentials",
                    "resource": audience,
                    "scope": scope,
                }
            ).encode(),
            headers={"Authorization": "Basic " + basic},
        )
        with opener.open(request, timeout=10) as response:
            grant = read_json_response(response, request.full_url)
        assert grant["scope"] == scope and grant["token_type"].lower() == "bearer"
        token = grant["access_token"]
        request = Request(catalog, headers={"Authorization": "Bearer " + token})
        try:
            response = opener.open(request, timeout=10)
        except HTTPError as exc:
            response = exc
        with response:
            assert response.status == status and response.geturl() == catalog
            if error:
                assert f'error="{error}"' in response.headers["WWW-Authenticate"]
            else:
                assert json.load(response) == {"count": 4}
    print(
        f"PASS Catalog {mode} with issuer-issued tokens: correct audience and scope 200, "
        "other audience 401 invalid_token, missing catalog:read 403 insufficient_scope.",
        flush=True,
    )


def main():
    args = arguments(argparse.ArgumentParser(description=__doc__))
    with (
        tempfile.TemporaryDirectory(prefix="zlynauth-catalog-") as temp,
        contextlib.ExitStack() as stack,
    ):
        work = Path(temp)
        env = environment()
        native = build_example(work, env, "native")
        resource = build_example(work, env, "resource")
        fixture = install_provider(work, env)
        pin = mint_tls(work)
        pem = str(work / "cert.pem")
        reader = {
            "password": secrets.token_urlsafe(32),
            "subject": secrets.token_urlsafe(18),
        }
        secret = secrets.token_urlsafe(32)

        check_secret = secrets.token_urlsafe(32)
        with reserve_port() as port, reserve_port() as jwt_port:
            addr = f"127.0.0.1:{port}"
            catalog = "https://" + addr + "/catalog"
            jwt_addr = f"127.0.0.1:{jwt_port}"
            jwt_catalog = "https://" + jwt_addr + "/catalog"
            settings = {
                **env,
                "RESOURCE_MODE": "introspect",
                "RESOURCE_CA_FILE": pem,
                "RESOURCE_URI": catalog,
                "RESOURCE_CLIENT_ID": "catalog-service",
                "RESOURCE_CLIENT_SECRET": secret,
                "APP_LISTEN": addr,
                "APP_TLS_CERT": pem,
                "APP_TLS_KEY": str(work / "key.pem"),
            }
            issuer, read = start_provider(
                stack,
                fixture,
                settings,
                "catalog",
                FIXTURE_USERS=json.dumps({"reader": reader}),
                FIXTURE_JWT_URI=jwt_catalog,
                FIXTURE_CHECK_SECRET=check_secret,
            )

        service = stack.enter_context(
            child([resource], work, {**settings, "RESOURCE_ISSUER": issuer})
        )
        wait_ready(service, port)
        jwt_settings = {
            **settings,
            "RESOURCE_ISSUER": issuer,
            "RESOURCE_MODE": "jwks",
            "RESOURCE_URI": jwt_catalog,
            "APP_LISTEN": jwt_addr,
        }
        del (
            jwt_settings["RESOURCE_CLIENT_ID"],
            jwt_settings["RESOURCE_CLIENT_SECRET"],
        )
        jwt_service = stack.enter_context(child([resource], work, jwt_settings))
        wait_ready(jwt_service, jwt_port)
        playwright = stack.enter_context(sync_playwright())
        browser = launch_browser(stack, playwright, args.chrome, pin)
        print("Browser", browser.version, flush=True)
        page = browser.new_page()
        tls = ssl.create_default_context(cafile=pem)
        # Every fixture request must work with an unreachable proxy. Children use env captured above.
        proxy_port = stack.enter_context(reserve_port())
        stack.enter_context(patch.dict(os.environ))
        for name in tuple(os.environ):
            if name.lower() in ("https_proxy", "no_proxy"):
                del os.environ[name]
        os.environ["HTTPS_PROXY"] = f"http://127.0.0.1:{proxy_port}"
        opener = build_opener(ProxyHandler({}), NoRedirect(), HTTPSHandler(context=tls))
        check_metadata(catalog, issuer, opener)
        client = stack.enter_context(
            child(
                [
                    native,
                    "-issuer",
                    issuer,
                    "-resource",
                    catalog,
                    "-client-id",
                    "catalog-reader",
                    "-callback-path",
                    "/callback/catalog",
                    "-ca-file",
                    pem,
                ],
                work,
                env,
                events=True,
                merge_stderr=True,
            )
        )
        location = authorization(client)
        query = parse_qs(urlsplit(location).query)
        assert location.startswith(issuer + "/") and query["resource"] == [catalog]
        assert query["scope"] == ["catalog:read"] and query[
            "code_challenge_method"
        ] == ["S256"]
        redirect = urlsplit(query["redirect_uri"][0])
        assert redirect.scheme == "http" and redirect.hostname in ("127.0.0.1", "::1")
        assert redirect.port > 0 and redirect.path == "/callback/catalog"

        page.goto(location)
        password(page, "reader", reader["password"])
        expect(page.get_by_text("catalog:read", exact=True)).to_be_visible()
        page.locator("#approve").click()
        expect(
            page.get_by_text("Authorization received. Return to the application.")
        ).to_be_visible()
        status = client.wait(timeout=30)
        output = client.stdout.read().strip()
        protocol = []
        try:
            for _ in range(3):
                protocol.append(read(timeout=2))
        except queue.Empty:
            pass
        expected = [
            {"endpoint": "/oauth/token", "status": 200},
            {"endpoint": "/oauth/introspect", "status": 200},
            {"endpoint": "/oauth/revoke", "status": 200},
        ]
        if status != 0 or output != "4 books" or protocol != expected:
            print(
                "Catalog exit status and protocol responses",
                status,
                protocol,
                file=sys.stderr,
            )
            raise AssertionError()
        print(
            "PASS catalog:read consent, PKCE loopback callback, token exchange, authenticated introspection, "
            "GET /catalog -> 4 books, and HTTP 200 from the revocation endpoint.",
            flush=True,
        )

        check_grants(
            catalog, issuer, opener, check_secret, "authenticated introspection"
        )
        check_grants(jwt_catalog, issuer, opener, check_secret, "RFC 9068 JWKS")


if __name__ == "__main__":
    sys.excepthook = report_failure
    main()
