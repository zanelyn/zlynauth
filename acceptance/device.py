# /// script
# requires-python = ">=3.11"
# dependencies = ["cryptography==51.0.0", "playwright==1.65.3"]
# ///
"""Exercise device authorization with the public CLI, real OP and introspecting catalog."""

import argparse
import contextlib
import json
import os
import queue
import secrets
import sys
import tempfile
import threading
import time
from pathlib import Path

from playwright.sync_api import expect, sync_playwright

sys.dont_write_bytecode = True
from browser_flows import password
from processes import run_stage
from support import (
    ROOT,
    build_example,
    child,
    environment,
    install_provider,
    launch_browser,
    mint_tls,
    report_failure,
    reserve_port,
    start_provider,
    wait_ready,
)

DEVICE_GRANT = "urn:ietf:params:oauth:grant-type:device_code"
REQUESTED = "catalog:read catalog:list catalog:write"


def authorize(browser, issuer, uri, code, pwd, approve):
    assert uri.startswith(issuer + "/") and "?" not in uri
    with browser.new_context() as context:
        # The device user's browser can reach only the OP, independently of the CLI.
        context.route(
            "**/*",
            lambda r: (
                r.continue_() if r.request.url.startswith(issuer + "/") else r.abort()
            ),
        )
        page = context.new_page()
        page.goto(uri)
        page.locator('input[name="user_code"]').fill(code)
        page.get_by_role("button", name="Continue", exact=True).click()
        expect(page.locator("code")).to_have_text(code)
        page.get_by_role("button", name="Continue", exact=True).click()
        password(page, "reader", pwd)
        expect(page.get_by_text("catalog:read", exact=True)).to_be_visible()
        page.locator("#approve" if approve else "#reject").click()
        if approve:
            expect(page.get_by_role("heading", name="Sign-in Success")).to_be_visible()


def read_instructions(proc, timeout=15):
    lines = queue.Queue()

    def pump():
        for _ in range(2):
            line = proc.stdout.readline()
            lines.put(line)
            if not line:
                return

    reader = threading.Thread(target=pump, daemon=True)
    reader.start()
    deadline = time.monotonic() + timeout
    collected = []
    for _ in range(2):
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise AssertionError("timed out waiting for device verification instructions")
        try:
            line = lines.get(timeout=remaining)
        except queue.Empty as exc:
            raise AssertionError(
                "timed out waiting for device verification instructions"
            ) from exc
        if not line:
            raise AssertionError(
                "device client closed stdout before printing instructions"
            )
        collected.append(line.rstrip("\r\n"))
    reader.join(timeout=1)
    return collected[0], collected[1]


def exercise(work, env, browser, pwd, read, cmd, client_id, scenario):
    issuer, catalog = env["OIDC_ISSUER"], env["RESOURCE_URI"]
    with child(
        cmd, work, {**env, "OIDC_CLIENT_ID": client_id}, events=True, merge_stderr=True
    ) as proc:
        assert read() == {
            "device": client_id,
            "resource": catalog,
            "redirect": False,
            "scope": "catalog:read" if client_id == "device-reader" else REQUESTED,
        }
        # The OP observed a pending poll. Read the CLI instructions separately.
        assert read(timeout=15) == {"error": "authorization_pending"}
        uri, code = read_instructions(proc)
        assert uri.startswith("Verification URL: ") and code.startswith("User code: ")
        if scenario != "expiry":
            authorize(
                browser,
                issuer,
                uri.removeprefix("Verification URL: "),
                code.removeprefix("User code: "),
                pwd,
                scenario != "denial",
            )
        status = proc.wait(timeout=30)
        output = proc.stdout.read().strip()
        if scenario == "expiry":
            assert status == 0 and output == "expired"
            print(
                "PASS The OP returned authorization_pending at least once; the unapproved device grant ended with expired.",
                flush=True,
            )
            return
        result = read()
        while result == {"error": "authorization_pending"}:
            result = read()
        if scenario == "denial":
            assert (
                result == {"error": "access_denied"}
                and status == 1
                and output == "Catalog request failed."
            )
            print(
                "PASS Browser consent denial reached the CLI through the OP token endpoint.",
                flush=True,
            )
            return
        assert result["grant"] == DEVICE_GRANT
        if scenario == "cli":
            assert (
                result["granted"] == "catalog:read"
                and status == 0
                and output == "4 books"
            )
            assert read() == {"introspection": 200, "active": True}
            assert read() == {"revocation": 200}
            print(
                "PASS --device: real user-code entry, confirmation, password and consent; pending, four books, revocation.",
                flush=True,
            )
            return
        assert set(result["granted"].split()) == {"catalog:read", "catalog:list"}
        active = {"introspection": 200, "active": True}
        assert read() == active and read() == active
        for scopes in ({"catalog:read", "catalog:list"}, {"catalog:list"}):
            refresh = read()
            assert refresh["grant"] == "refresh_token"
            assert (
                set(refresh["requested"].split())
                == set(refresh["granted"].split())
                == scopes
            )
            assert read() == active
        assert read() == {"revocation": 200}
        assert read() == {"introspection": 200, "active": False}
        assert status == 0 and output == "checked"
        print(
            "PASS Device bearer: catalog 200, other audience 401, narrowed refresh 403, revoked bearer inactive/401.",
            flush=True,
        )


def main():
    if not __debug__:
        raise SystemExit("Run acceptance with Python assertions enabled.")
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--chrome", action="store_true", help="use installed Google Chrome"
    )
    args = parser.parse_args()
    with (
        tempfile.TemporaryDirectory(prefix="zlynauth-device-") as temp,
        contextlib.ExitStack() as stack,
    ):
        work = Path(temp)
        env = environment()
        cli = build_example(work, env, "native")
        api = build_example(work, env, "resource")
        probe = work / ("grant-probe.exe" if os.name == "nt" else "grant-probe")
        run_stage(
            "Build device probe",
            ["go", "build", "-o", probe, "./acceptance/testdata/device"],
            cwd=ROOT,
            env={**env, "GOFLAGS": " "},
        )
        fixture = install_provider(work, env)
        pin = mint_tls(work)
        pem = str(work / "cert.pem")
        pwd = secrets.token_urlsafe(32)
        with reserve_port() as catalog_port, reserve_port() as other_port:
            ports = (catalog_port, other_port)
            catalog, other = (f"https://127.0.0.1:{p}/catalog" for p in ports)
            settings = {
                **env,
                "APP_TLS_CERT": pem,
                "APP_TLS_KEY": str(work / "key.pem"),
                "RESOURCE_CA_FILE": pem,
                "RESOURCE_MODE": "introspect",
                "RESOURCE_CLIENT_ID": "catalog-service",
                "RESOURCE_CLIENT_SECRET": secrets.token_urlsafe(32),
                "RESOURCE_URI": catalog,
                "FIXTURE_OTHER_CATALOG": other,
            }
            issuer, read = start_provider(
                stack,
                fixture,
                settings,
                "device",
                FIXTURE_USERS=json.dumps(
                    {"reader": {"password": pwd, "subject": secrets.token_urlsafe(18)}}
                ),
            )
        for port, uri in zip(ports, (catalog, other), strict=True):
            service = stack.enter_context(
                child(
                    [api],
                    work,
                    {
                        **settings,
                        "RESOURCE_ISSUER": issuer,
                        "RESOURCE_URI": uri,
                        "APP_LISTEN": f"127.0.0.1:{port}",
                    },
                )
            )
            wait_ready(service, port)
        browser = launch_browser(
            stack, stack.enter_context(sync_playwright()), args.chrome, pin
        )
        print("Browser", browser.version, flush=True)
        cli_cmd = [
            cli,
            "--device",
            "-issuer",
            issuer,
            "-client-id",
            "device-reader",
            "-resource",
            catalog,
            "-ca-file",
            pem,
        ]
        for cmd, client_id, scenario in (
            (cli_cmd, "device-reader", "cli"),
            ([probe], "device-probe", "probe"),
            (cli_cmd, "device-reader", "denial"),
            ([probe], "expiring-device", "expiry"),
        ):
            exercise(
                work,
                {**settings, "OIDC_ISSUER": issuer},
                browser,
                pwd,
                read,
                cmd,
                client_id,
                scenario,
            )


if __name__ == "__main__":
    sys.excepthook = report_failure
    main()
