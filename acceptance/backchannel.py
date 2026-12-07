# /// script
# requires-python = ">=3.11"
# dependencies = ["cryptography==51.0.0", "playwright==1.65.3"]
# ///
"""End live application sessions through the pinned OP's back-channel logout."""

import argparse
import contextlib
import json
import os
import secrets
import sys
import tempfile
import time
from pathlib import Path

from playwright.sync_api import sync_playwright

sys.dont_write_bytecode = True
from browser_flows import password, signed, unsigned
from processes import run_stage
from support import (
    ROOT,
    build_example,
    child,
    environment,
    events,
    install_provider,
    launch_browser,
    mint_tls,
    report_failure,
    reserve_port,
    running_web,
)


def login(page, origin, users, name):
    page.goto(origin + "/login")
    password(page, name, users[name]["password"])
    page.locator("#approve").click()
    signed(page, name)


def cookie(page, origin):
    return next(
        c["value"]
        for c in page.context.cookies(origin)
        if c["name"] == "__Host-zlynauth-example-session"
    )


def logout_at_op(page, issuer, read, require_sid, status):
    page.goto(issuer + "/oauth/logout")
    page.get_by_role("button", name="Yes, sign me out", exact=True).click()
    delivery = read()
    issued = delivery.pop("issued")
    expires = delivery.pop("expires")
    assert delivery == {"delivery": status, "sub": True, "sid": require_sid}
    assert type(issued) is int and type(expires) is int and expires - issued == 120
    now = time.time()
    assert issued <= now < expires
    return time.monotonic() + (expires - now)


def retry(op, read):
    op.stdin.write("retry\n")
    op.stdin.flush()
    assert read() == {"retry": 200}


def bounded_example(work, env):
    # Compile the same store and route, with capacity small enough to fill in
    # two browser sessions. The regular example keeps its production capacity.
    source = ROOT / "examples/web/backchannel.go"
    before = "const maxLogoutReceipts = 4096"
    original = source.read_text(encoding="utf-8")
    assert original.count(before) == 1
    alternate = work / "bounded.go"
    alternate.write_text(
        original.replace(before, "const maxLogoutReceipts = 1"), encoding="utf-8"
    )
    overlay = work / "overlay.json"
    overlay.write_text(json.dumps({"Replace": {str(source): str(alternate)}}))
    binary = work / ("bounded-web.exe" if os.name == "nt" else "bounded-web")
    run_stage(
        "Build bounded web example",
        ["go", "build", "-overlay", overlay, "-o", binary, "."],
        cwd=source.parent,
        env={**env, "GOFLAGS": " "},
    )
    return binary


def exercise(work, env, fixture, web, browser, require_sid, *, bounded=False):
    users = {
        name: {
            "subject": secrets.token_urlsafe(18),
            "password": secrets.token_urlsafe(32),
        }
        for name in ("alice", "bob")
    }
    with contextlib.ExitStack() as stack:
        with reserve_port() as port:
            origin = f"https://localhost:{port}"
            settings = {
                **env,
                "APP_ORIGIN": origin,
                "OIDC_CLIENT_ID": "web",
                "OIDC_CLIENT_SECRET": secrets.token_urlsafe(32),
                "OIDC_REQUIRE_BACKCHANNEL_LOGOUT_SESSION_ID": str(require_sid).lower(),
                "APP_TLS_CERT": str(work / "cert.pem"),
                "APP_TLS_KEY": str(work / "key.pem"),
                "OIDC_CA_FILE": str(work / "cert.pem"),
            }
            op = stack.enter_context(
                child(
                    ["node", "issuer.mjs", "backchannel"],
                    fixture,
                    {
                        **settings,
                        "NODE_EXTRA_CA_CERTS": settings["APP_TLS_CERT"],
                        "FIXTURE_USERS": json.dumps(users),
                    },
                    events=True,
                    input_pipe=True,
                )
            )
            read = events(op.stdout)
            issuer = read()["issuer"]
        stack.enter_context(
            running_web(
                web,
                work,
                {
                    **settings,
                    "OIDC_ISSUER": issuer,
                    "APP_ACCOUNTS_JSON": json.dumps(
                        {issuer: {u["subject"]: n for n, u in users.items()}}
                    ),
                },
            )
        )
        pages = [
            stack.enter_context(browser.new_context()).new_page() for _ in range(3)
        ]
        accounts = ["alice", "alice", "bob"]
        for page, name in zip(pages, accounts, strict=True):
            login(page, origin, users, name)
            assert read() == {"uniqueSID": require_sid}
        cookies = [cookie(p, origin) for p in pages]
        assert len(set(cookies)) == 3

        # Go straight to the OP. The RP receives no browser logout request.
        first_deadline = logout_at_op(pages[0], issuer, read, require_sid, 200)
        for i, page in enumerate(pages):
            assert cookie(page, origin) == cookies[i]
            page.goto(origin)
            if i == 0 or (i == 1 and not require_sid):
                unsigned(page)
            else:
                signed(page, accounts[i])

        # A duplicate sub-only notification must spare this new Alice session.
        login(pages[0], origin, users, "alice")
        assert read() == {"uniqueSID": require_sid}
        retry(op, read)
        pages[0].reload()
        signed(pages[0], "alice")
        if bounded:
            # The OP gives logout tokens a two-minute lifetime. Issue its second
            # token while the first receipt is still live, with 30s to observe
            # rollback and ample time to retry after the first receipt expires.
            time.sleep(max(0, first_deadline - 30 - time.monotonic()))
            second_deadline = logout_at_op(pages[1], issuer, read, require_sid, 400)
            assert second_deadline > first_deadline
            pages[1].goto(origin)
            signed(pages[1], "alice")
            assert cookie(pages[1], origin) == cookies[1]
            time.sleep(max(0, first_deadline + 1 - time.monotonic()))
            retry(op, read)
            pages[1].reload()
            unsigned(pages[1])
            for i in (0, 2):
                pages[i].reload()
                signed(pages[i], accounts[i])
            print(
                "PASS Full receipt store returned 400 and preserved the session; exact retry committed after capacity freed.",
                flush=True,
            )
        else:
            print(
                "PASS",
                "sid-scoped" if require_sid else "subject-wide",
                "OP logout,"
                " independent session isolation, unchanged RP cookies and idempotent redelivery.",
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
        tempfile.TemporaryDirectory(prefix="zlynauth-backchannel-") as temp,
        contextlib.ExitStack() as stack,
    ):
        work = Path(temp)
        env = environment()
        web = build_example(work, env, "web")
        fixture = install_provider(work, env)
        browser = launch_browser(
            stack, stack.enter_context(sync_playwright()), args.chrome, mint_tls(work)
        )
        print("Browser", browser.version, flush=True)
        for require_sid in (True, False):
            exercise(work, env, fixture, web, browser, require_sid)
        exercise(
            work, env, fixture, bounded_example(work, env), browser, True, bounded=True
        )


if __name__ == "__main__":
    sys.excepthook = report_failure
    main()
