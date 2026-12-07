# /// script
# requires-python = ">=3.11"
# dependencies = ["cryptography==51.0.0", "playwright==1.65.3"]
# ///
"""Run the standalone Web example with two disposable OpenID Providers."""

import argparse
import contextlib
import json
import secrets
import sys
import tempfile
from pathlib import Path

from playwright.sync_api import sync_playwright

sys.dont_write_bytecode = True
from browser_flows import (
    primary_flow,
    provider_post_logout_flow,
    secondary_flow,
)
from external import external_flow
from support import (
    arguments,
    build_example,
    digest,
    environment,
    install_provider,
    launch_browser,
    mint_tls,
    report_failure,
    reserve_port,
    running_web,
    start_provider,
)


def test_users(*names):
    return {
        name: {
            "subject": secrets.token_urlsafe(18),
            "password": secrets.token_urlsafe(32),
        }
        for name in names
    }


def main():
    args = arguments(argparse.ArgumentParser(description=__doc__), external=True)
    if args.external:
        external_flow(args)
        return
    with (
        tempfile.TemporaryDirectory(prefix="zlynauth-web-") as directory,
        contextlib.ExitStack() as stack,
    ):
        work = Path(directory)
        env = environment()
        app = build_example(work, env, "web")
        fixture = install_provider(work, env)
        before = digest(app)
        pin = mint_tls(work)
        users = test_users("alice", "bob")
        alternate = {
            "alice": {
                "subject": users["alice"]["subject"],
                "password": secrets.token_urlsafe(32),
            }
        }
        with reserve_port() as app_port:
            origin = f"https://localhost:{app_port}"
            settings = {
                **env,
                "APP_ORIGIN": origin,
                "APP_TLS_CERT": str(work / "cert.pem"),
                "APP_TLS_KEY": str(work / "key.pem"),
                "OIDC_CA_FILE": str(work / "cert.pem"),
                "OIDC_CLIENT_ID": "web",
                "OIDC_CLIENT_SECRET": secrets.token_urlsafe(32),
            }
            secondary, read = start_provider(
                stack,
                fixture,
                settings,
                "secondary",
                FIXTURE_USERS=json.dumps(alternate),
            )
            settings["OIDC_POST_LOGOUT_REDIRECT_URI"] = origin + "/logged-out"
            primary, _ = start_provider(
                stack, fixture, settings, "primary", FIXTURE_USERS=json.dumps(users)
            )

        playwright = stack.enter_context(sync_playwright())
        browser = launch_browser(stack, playwright, args.chrome, pin)
        print("Browser", browser.version, flush=True)
        settings["APP_ACCOUNTS_JSON"] = json.dumps(
            {
                primary: {
                    user["subject"]: "primary-" + name for name, user in users.items()
                },
                secondary: {alternate["alice"]["subject"]: "secondary-alice"},
            }
        )
        profile = browser.new_context()
        separate_browser = launch_browser(stack, playwright, args.chrome, pin)
        separate = separate_browser.new_context()
        first, second, other = (
            profile.new_page(),
            profile.new_page(),
            separate.new_page(),
        )
        primary_settings = {**settings, "OIDC_ISSUER": primary}
        with running_web(app, work, primary_settings):
            # An older example owns this port. The second process cannot be ready.
            try:
                with running_web(app, work, primary_settings):
                    raise AssertionError("reported another process's listener as ready")
            except ChildProcessError:
                pass
            callback = primary_flow(
                profile,
                first,
                second,
                other,
                origin,
                primary,
                users,
            )
        with (
            running_web(
                app,
                work,
                {**settings, "OIDC_ISSUER": primary, "OIDC_LOGOUT_METHOD": "POST"},
            ),
            browser.new_context() as post_profile,
            separate_browser.new_context() as post_separate,
        ):
            provider_post_logout_flow(
                post_profile.new_page(),
                post_profile.new_page(),
                post_separate.new_page(),
                origin,
                primary,
                users,
            )
        with running_web(app, work, {**settings, "OIDC_ISSUER": secondary}):
            secondary_flow(
                first,
                second,
                other,
                origin,
                secondary,
                callback,
                alternate["alice"]["password"],
                read,
            )
        assert digest(app) == before
        print("PASS Both issuers used the same examples/web binary.", flush=True)


if __name__ == "__main__":
    sys.excepthook = report_failure
    main()
