"""Process, TLS, and browser helpers for the standalone acceptance checks."""

import base64
import contextlib
import datetime
import hashlib
import ipaddress
import json
import os
import queue
import re
import shutil
import socket
import subprocess
import sys
import threading
import time
import traceback
from pathlib import Path
from urllib.request import HTTPRedirectHandler

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from processes import run_stage

ACCEPTANCE = Path(__file__).resolve().parent
ROOT = ACCEPTANCE.parent


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


# HTTP media type parameters use token names and token or quoted-string values.
_HTTP_TOKEN = r"[!#$%&'*+.^_`|~A-Za-z0-9-]+"
_QUOTED_STRING = r'"(?:[\t !#-\[\]-~\x80-\xff]|\\[\t -~\x80-\xff])*"'
_PARAMETER = re.compile(
    rf"[ \t]*;[ \t]*({_HTTP_TOKEN})=(?:{_HTTP_TOKEN}|{_QUOTED_STRING})"
)


def read_json_response(response, url):
    assert response.status == 200 and response.geturl() == url
    values = response.headers.get_all("Content-Type", [])
    assert len(values) == 1
    media, separator, rest = values[0].strip(" \t").partition(";")
    assert media.rstrip(" \t").lower() == "application/json"
    parameters = separator + rest
    names = set()
    offset = 0
    while offset < len(parameters):
        match = _PARAMETER.match(parameters, offset)
        assert match and match[1].lower() not in names
        names.add(match[1].lower())
        offset = match.end()
    return json.load(response)


def arguments(parser, *, external=False):
    if not __debug__:
        raise SystemExit("Run acceptance with Python assertions enabled.")
    parser.add_argument(
        "--chrome", action="store_true", help="use installed Google Chrome"
    )
    if external:
        parser.add_argument(
            "--external",
            action="store_true",
            help="sign in with an already running issuer",
        )
    return parser.parse_args()


def environment():
    return {
        **{
            key: value
            for key, value in os.environ.items()
            if not key.startswith(("OIDC_", "APP_", "RESOURCE_", "FIXTURE_"))
        },
        "GOWORK": "off",
    }


def mint_tls(work):
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name(
        [x509.NameAttribute(NameOID.COMMON_NAME, "Disposable local acceptance")]
    )
    now = datetime.datetime.now(datetime.UTC)
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(minutes=5))
        .not_valid_after(now + datetime.timedelta(days=1))
        .add_extension(
            x509.SubjectAlternativeName(
                [
                    x509.DNSName("localhost"),
                    x509.IPAddress(ipaddress.IPv4Address("127.0.0.1")),
                ]
            ),
            critical=False,
        )
        .sign(key, hashes.SHA256())
    )
    pem = serialization.Encoding.PEM
    (work / "cert.pem").write_bytes(cert.public_bytes(pem))
    (work / "key.pem").write_bytes(
        key.private_bytes(
            pem, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
        )
    )
    return public_key_pin(cert)


def public_key_pin(cert):
    spki = cert.public_key().public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
    )
    return base64.b64encode(hashlib.sha256(spki).digest()).decode()


def digest(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def build_example(work, env, name):
    suffix = ".exe" if os.name == "nt" else ""
    app = work / ("example-" + name + suffix)
    # A nonempty value also overrides flags persisted by go env -w.
    build_env = {key: value for key, value in env.items() if key.upper() != "GOFLAGS"}
    build_env["GOFLAGS"] = " "
    run_stage(
        f"Build {name} example",
        ["go", "build", "-o", app, "."],
        cwd=ROOT / "examples" / name,
        env=build_env,
    )
    print(f"examples/{name} SHA-256", digest(app), flush=True)
    return app


def install_provider(work, env):
    fixture = work / "provider"
    shutil.copytree(
        ACCEPTANCE / "provider", fixture, ignore=shutil.ignore_patterns("node_modules")
    )
    npm = shutil.which("npm.cmd" if os.name == "nt" else "npm")
    if not npm:
        raise SystemExit("Install npm alongside Node.js.")
    run_stage(
        "Install provider dependencies",
        [npm, "ci", "--ignore-scripts", "--no-audit", "--no-fund"],
        cwd=fixture,
        env=env,
    )
    print(
        "oidc-provider",
        json.loads((fixture / "node_modules/oidc-provider/package.json").read_text())[
            "version"
        ],
        flush=True,
    )
    return fixture


@contextlib.contextmanager
def child(command, work, env, *, events=False, input_pipe=False, merge_stderr=False):
    proc = subprocess.Popen(
        command,
        cwd=work,
        env=env,
        stdin=subprocess.PIPE if input_pipe else subprocess.DEVNULL,
        text=True,
        stdout=subprocess.PIPE if events else subprocess.DEVNULL,
        stderr=subprocess.STDOUT if merge_stderr else subprocess.DEVNULL,
    )
    try:
        yield proc
    finally:
        if proc.poll() is None:
            proc.terminate()
        try:
            proc.wait(timeout=10)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait()
        if proc.stdout:
            proc.stdout.close()
        if proc.stdin:
            proc.stdin.close()


def events(stream, prefix="fixture "):
    messages = queue.Queue()

    def drain():
        for line in stream:
            if line.startswith(prefix):
                messages.put(line.removeprefix(prefix))
        messages.put(None)

    threading.Thread(target=drain, daemon=True).start()

    def read(timeout=30):
        line = messages.get(timeout=timeout)
        if line is None:
            raise ChildProcessError("child exited before its next event")
        return json.loads(line)

    return read


@contextlib.contextmanager
def running_web(app, work, env):
    with child([app], work, env, events=True) as proc:
        if events(proc.stdout, prefix="")() != {"event": "listening"}:
            raise RuntimeError("web example did not report its own HTTPS listener")
        yield
        if proc.poll() is not None:
            raise RuntimeError("web example exited during acceptance")


def start_provider(stack, fixture, env, mode, **settings):
    proc = stack.enter_context(
        child(["node", "issuer.mjs", mode], fixture, {**env, **settings}, events=True)
    )
    read = events(proc.stdout)
    return read()["issuer"], read


@contextlib.contextmanager
def reserve_port():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        yield sock.getsockname()[1]


def wait_ready(proc, port):
    deadline = time.monotonic() + 15
    while proc.poll() is None and time.monotonic() < deadline:
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.5):
                return
        except OSError:
            time.sleep(0.08)
    raise RuntimeError("service did not start")


def launch_browser(stack, playwright, chrome, pin, *, headless=True):
    browser = playwright.chromium.launch(
        channel="chrome" if chrome else None,
        headless=headless,
        args=["--ignore-certificate-errors-spki-list=" + pin],
    )
    stack.callback(browser.close)
    return browser


def report_failure(kind, _, trace):
    # Browser exceptions may contain callback URLs and inputs. Report only source locations.
    print("FAIL", kind.__name__, file=sys.stderr)
    for frame in traceback.extract_tb(trace):
        if Path(frame.filename).resolve().parent == ACCEPTANCE:
            print(
                f"  {Path(frame.filename).name}:{frame.lineno} in {frame.name}",
                file=sys.stderr,
            )
