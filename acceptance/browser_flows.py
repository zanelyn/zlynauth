"""Drive the standalone application's UI and both issuers' real consent forms."""

from http.cookies import SimpleCookie
from urllib.parse import parse_qs, urlsplit

from playwright.sync_api import expect

LOCAL_LOGOUT = "Sign out of this app"
PROVIDER_LOGOUT = "Sign out of this app and provider"


def signed(page, account):
    expect(page.get_by_text("Local account: " + account, exact=True)).to_be_visible()


def unsigned(page):
    expect(page.get_by_role("link", name="Sign in", exact=True)).to_be_visible()


def sign_in(page):
    page.get_by_role("link", name="Sign in", exact=True).click()


def sign_out(page):
    page.get_by_role("button", name=LOCAL_LOGOUT, exact=True).click()


def password(page, user, password):
    page.locator("#username").fill(user)
    page.locator("#password").fill(password)
    page.locator("#password-form button[type=submit]").click()


def passed(message):
    print("PASS", message, flush=True)


def expect_sso(page):
    expect(page.locator("#approve")).to_be_visible()
    expect(page.locator("#password-form")).to_have_count(0)


def provider_logout(page, origin, issuer, method):
    endpoint = issuer + "/oauth/logout"
    with page.expect_request(
        lambda req: req.is_navigation_request() and req.url.split("?", 1)[0] == endpoint
    ) as navigation:
        page.get_by_role("button", name=PROVIDER_LOGOUT, exact=True).click()
    request = navigation.value
    query = urlsplit(request.url).query
    assert request.method == method
    if method == "POST":
        assert not query
        fields = parse_qs(request.post_data)
        assert fields.get("id_token_hint")
    else:
        fields = parse_qs(query)
        assert "id_token_hint" not in fields
    assert fields.get("post_logout_redirect_uri") == [origin + "/logged-out"]
    if method == "GET":
        assert fields.get("client_id") == ["web"]
    expect(page.get_by_role("button", name="Yes, sign me out")).to_be_visible()


def finish_provider_logout(page, origin, label):
    with page.expect_request(origin + "/logged-out"):
        page.get_by_role("button", name=label, exact=True).click()
    unsigned(page)


def cancel_provider_logout(first, second, other, origin, issuer):
    provider_logout(first, origin, issuer, "GET")
    second.reload()
    unsigned(second)
    other.reload()
    signed(other, "primary-alice")
    finish_provider_logout(first, origin, "No, stay signed in")
    sign_in(first)
    expect_sso(first)
    first.locator("#approve").click()
    signed(first, "primary-bob")
    signed(second, "primary-bob")
    passed(
        "Cancelling provider logout kept both app tabs signed out until SSO signed Bob back in."
    )


def confirm_provider_logout(first, second, other, origin, issuer, users, method):
    provider_logout(first, origin, issuer, method)
    second.reload()
    unsigned(second)
    finish_provider_logout(first, origin, "Yes, sign me out")
    sign_in(first)
    expect(first.locator("#password-form")).to_be_visible()
    password(first, "bob", users["bob"]["password"])
    first.locator("#approve").click()
    signed(first, "primary-bob")
    signed(second, "primary-bob")
    other.reload()
    signed(other, "primary-alice")
    sign_out(other)
    unsigned(other)
    sign_in(other)
    expect_sso(other)
    other.locator("#approve").click()
    signed(other, "primary-alice")
    passed(
        f"Confirming provider logout via {method} required Bob to authenticate again. "
        "The independent browser kept Alice's app and provider sessions."
    )


def provider_post_logout_flow(first, second, other, origin, issuer, users):
    for page, name in ((first, "bob"), (other, "alice")):
        page.goto(origin)
        sign_in(page)
        password(page, name, users[name]["password"])
        page.locator("#approve").click()
        signed(page, "primary-" + name)
    second.goto(origin)
    signed(second, "primary-bob")
    confirm_provider_logout(first, second, other, origin, issuer, users, "POST")


def primary_flow(primary, first, second, other, origin, issuer, users):
    for page in (first, second, other):
        page.goto(origin)

    # Release both requests after Chromium has sent them without an app session.
    requests = []

    def hold_login(route):
        cookies = SimpleCookie(route.request.all_headers().get("cookie", ""))
        assert "__Host-zlynauth-example-session" not in cookies
        assert "__Host-zlynauth-example-browser" in cookies
        requests.append(route)

    primary.route(origin + "/login", hold_login)
    for page in (first, second):
        page.evaluate("setTimeout(() => location.assign('/login'), 0)")
    for _ in range(200):
        if len(requests) == 2:
            break
        first.wait_for_timeout(25)
    assert len(requests) == 2
    for route in requests:
        route.continue_()
    for page in (first, second):
        expect(page.locator("#password-form")).to_be_visible()
    primary.unroute(origin + "/login", hold_login)
    password(first, "alice", users["alice"]["password"])
    password(second, "alice", users["alice"]["password"])
    for page in (first, second):
        expect(page.locator("#approve")).to_be_visible()
    second.locator("#reject").click()
    expect(second.get_by_text("Sign-in was cancelled.")).to_be_visible()
    unsigned(second)
    first.locator("#approve").click()
    signed(first, "primary-alice")
    signed(second, "primary-alice")
    passed(
        "Two anonymous tabs started sign-in. One denied consent and the other signed in both tabs."
    )

    sign_in(other)
    password(other, "alice", users["alice"]["password"])
    other.locator("#approve").click()
    signed(other, "primary-alice")
    first.get_by_role("link", name="Switch account").click()
    first.get_by_role("button", name="Cancel", exact=True).click()
    expect(first.get_by_text("Sign-in was cancelled.")).to_be_visible()
    signed(first, "primary-alice")
    signed(second, "primary-alice")
    first.get_by_role("link", name="Switch account").click()
    first.locator("#other-account").click()
    password(first, "bob", users["bob"]["password"])
    first.locator("#approve").click()
    signed(first, "primary-bob")
    signed(second, "primary-bob")
    other.reload()
    signed(other, "primary-alice")
    passed(
        "Cancel preserved Alice. Switching to Bob updated both tabs and left the other profile at Alice."
    )

    sign_out(first)
    unsigned(first)
    unsigned(second)
    other.reload()
    signed(other, "primary-alice")
    passed(
        "Local sign-out cleared both tabs and preserved the separate profile's app session."
    )

    first.goto(origin + "/projects")
    second.goto(origin + "/settings")
    for page in (first, second):
        sign_in(page)
        expect_sso(page)
    for page, title in ((second, "Settings"), (first, "Projects")):
        page.locator("#approve").click()
        expect(page.get_by_role("heading", name=title, exact=True)).to_be_visible()
        assert urlsplit(page.url).path == "/" + title.lower()
        signed(page, "primary-bob")
    signed(other, "primary-alice")
    passed(
        "Local sign-out preserved provider SSO. Two deep links reused it and returned each tab to its own page."
    )
    cancel_provider_logout(first, second, other, origin, issuer)
    confirm_provider_logout(first, second, other, origin, issuer, users, "GET")
    sign_out(first)
    unsigned(first)
    unsigned(second)

    # Keep this genuine pending navigation in memory while the example restarts.
    pattern = origin + "/callback?**"

    def hold_callback(route):
        route.fulfill(status=200, content_type="text/plain", body="Callback held")

    second.route(pattern, hold_callback)
    sign_in(second)
    with second.expect_request(pattern) as navigation:
        second.locator("#approve").click()
    callback = navigation.value.url
    assert urlsplit(callback).path == "/callback" and "code" in parse_qs(
        urlsplit(callback).query
    )
    second.unroute(pattern, hold_callback)
    return callback


def secondary_flow(
    first, second, other, origin, issuer, callback, alice_password, read_event
):
    response = second.goto(callback)
    assert response.status == 400
    expect(second.get_by_text("Sign-in rejected", exact=True)).to_be_visible()
    for page in (first, second, other):
        page.goto(origin)
        unsigned(page)
    passed(
        "The restarted example rejected the previous issuer's pending callback and cleared its local sessions."
    )

    with second.expect_request(
        lambda req: req.url.startswith(issuer + "/") and "code_challenge=" in req.url
    ) as navigation:
        sign_in(second)
    query = parse_qs(urlsplit(navigation.value.url).query)
    assert query["scope"] == ["openid"] and query["code_challenge_method"] == ["S256"]
    assert query.get("nonce") and query.get("state")
    password(second, "alice", alice_password)
    second.get_by_role("button", name="Continue", exact=True).click()
    signed(second, "secondary-alice")
    signed(first, "secondary-alice")
    evidence = [read_event() for _ in range(3)]
    assert {"endpoint": "/.well-known/openid-configuration", "status": 200} in evidence
    assert {"endpoint": "/keys", "status": 200} in evidence
    assert {"optionalClaims": []} in evidence
    other.reload()
    unsigned(other)
    passed(
        "Discovery and JWKS supported sign-in with openid and a signed ID token without name, email or picture."
    )
    expect(second.get_by_role("button", name=PROVIDER_LOGOUT, exact=True)).to_have_count(0)
    sign_out(second)
    unsigned(first)
    unsigned(second)
    passed(
        "The second issuer had no provider logout endpoint. Local sign-out worked across both tabs."
    )
