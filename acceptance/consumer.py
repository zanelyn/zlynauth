"""Build and test each example against an exact Go module version."""

import argparse
import json
import os
import re
import shutil
import stat
import subprocess
import sys
import tempfile
from pathlib import Path
from zipfile import ZipFile

sys.dont_write_bytecode = True
from processes import run_stage

MODULE = "github.com/zanelyn/zlynauth"
EXAMPLES = Path(__file__).resolve().parent.parent / "examples"
_NUM = r"(?:0|[1-9][0-9]*)"
_PRE = r"(?:0|[1-9][0-9]*|[0-9]*[A-Za-z-][0-9A-Za-z-]*)"
VERSION = re.compile(
    rf"v{_NUM}\.{_NUM}\.{_NUM}(?:-{_PRE}(?:\.{_PRE})*)?(?:\+incompatible)?"
)


def is_link(path):
    info = path.lstat()
    return stat.S_ISLNK(info.st_mode) or bool(
        getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT
    )


def ignore_links(directory, names):
    # Keep the temporary checkout independent, including on Windows junctions.
    return [name for name in names if is_link(Path(directory) / name)]


def verify_example(directory, example, version, env):
    def go(stage, *args, capture=False):
        return run_stage(
            stage,
            ["go", *args],
            cwd=directory,
            env=env,
            capture=capture,
        )

    manifest = json.loads(
        go("Read consumer manifest", "mod", "edit", "-json", capture=True)
    )
    replacements = []
    for entry in manifest["Replace"] or []:
        old = entry["Old"]
        target = old["Path"]
        if old.get("Version"):
            target += "@" + old["Version"]
        replacements.append(f"-dropreplace={target}")

    go(
        "Update consumer manifest",
        "mod",
        "edit",
        f"-module=consumer.example/zlynauth/{example}",
        *replacements,
        f"-require={MODULE}@{version}",
    )
    go("Tidy consumer dependencies", "mod", "tidy")
    resolved = json.loads(
        go(
            "Resolve consumer module", "list", "-mod=readonly", "-m", "-json",
            MODULE, capture=True,
        )
    )
    download = json.loads(
        go(
            "Download consumer module", "mod", "download", "-json",
            f"{MODULE}@{version}", capture=True,
        )
    )
    if (
        resolved.get("Version") != version
        or resolved.get("Replace")
        or not download.get("Dir")
        or resolved.get("Dir") != download["Dir"]
        or not download.get("Sum")
    ):
        raise ValueError(
            f"{example} did not resolve {MODULE}@{version} from the module cache"
        )

    go("Verify consumer modules", "mod", "verify")
    go("Build consumer", "build", "-mod=readonly", "./...")
    go("Test consumer", "test", "-mod=readonly", "-count=1", "./...")
    print(f"{example} {MODULE}@{version} {download['Sum']}", flush=True)


def candidate(revision, work, env):
    root = EXAMPLES.parent
    # Both archives come from one isolated object database and the same revision.
    version = run_stage(
        "Build candidate archives",
        [
            "go",
            "-C",
            "engineering",
            "run",
            "-buildvcs=false",
            "./candidate",
            str(root),
            revision,
            str(work),
        ],
        cwd=root,
        env=env,
        capture=True,
    ).strip()
    examples_zip = work / "examples.zip"
    with ZipFile(examples_zip) as examples:
        members = [
            item
            for item in examples.infolist()
            if not stat.S_ISLNK(item.external_attr >> 16)
        ]
        examples.extractall(work, members)
    proxy = work / "proxy"
    versions = proxy / MODULE / "@v"
    versions.mkdir(parents=True)
    archive = versions / (version + ".zip")
    (work / "module.zip").rename(archive)
    with ZipFile(archive) as module:
        manifest = module.read(f"{MODULE}@{version}/go.mod")
    (versions / (version + ".mod")).write_bytes(manifest)
    (versions / (version + ".info")).write_text(
        json.dumps({"Version": version}), encoding="utf-8"
    )
    # Public dependencies retain the caller's proxy and checksum verification.
    fallback = run_stage(
        "Read consumer proxy configuration",
        ["go", "env", "GOPROXY"],
        env=env,
        capture=True,
    ).strip()
    env.update(
        GOPROXY=proxy.as_uri() + "," + fallback,
        GONOSUMDB=MODULE,
    )
    print(f"Candidate {version}", flush=True)
    return version


def main():
    if not __debug__:
        raise SystemExit("Run acceptance with Python assertions enabled.")
    parser = argparse.ArgumentParser(description=__doc__)
    inputs = parser.add_mutually_exclusive_group(required=True)
    inputs.add_argument("version", nargs="?", help="exact published or proxy version")
    inputs.add_argument(
        "--revision", help="build a temporary module proxy from this Git revision"
    )
    parser.add_argument(
        "--offline", action="store_true", help="use the existing local Go module cache"
    )
    args = parser.parse_args()
    if args.offline and args.revision is not None:
        parser.error("--offline requires an exact Go module version")
    if args.version is not None and not VERSION.fullmatch(args.version):
        parser.error("pass an exact Go module version")

    # Override GOFLAGS, including values set using go env -w, to prevent overlays
    # or alternate go.mod files from changing the consumer under test.
    env = {**os.environ, "GOWORK": "off", "GOFLAGS": " "}
    try:
        with tempfile.TemporaryDirectory(prefix="zlynauth-consumer-") as temporary:
            work = Path(temporary)
            examples = work / "examples"
            if args.revision is not None:
                version = candidate(args.revision, work, env)
            else:
                version = args.version
                if is_link(EXAMPLES):
                    raise ValueError("examples directory must not be a link")
                shutil.copytree(EXAMPLES, examples, ignore=ignore_links)
            env["GONOPROXY"] = "none"
            if args.offline:
                env.update(
                    GOPROXY="off",
                    GOSUMDB="off",
                    GOTOOLCHAIN="local",
                    GOVCS="*:off",
                )
            else:
                # Keep Go's temporary cache directories writable for cleanup.
                env.update(GOFLAGS="-modcacherw", GOMODCACHE=str(work / "modcache"))
            modules = sorted(examples.rglob("go.mod"))
            required = {
                examples / role / "go.mod" for role in ("web", "native", "resource")
            }
            missing = required.difference(modules)
            if missing:
                names = ", ".join(sorted(p.parent.name for p in missing))
                raise ValueError(f"missing required examples: {names}")
            for manifest in modules:
                example = manifest.parent.relative_to(work).as_posix()
                verify_example(manifest.parent, example, version, env)
    except (OSError, ValueError, subprocess.CalledProcessError) as error:
        parser.exit(1, f"consumer check failed: {error}\n")


if __name__ == "__main__":
    main()
