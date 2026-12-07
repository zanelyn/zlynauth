"""Bound the build and module commands used by acceptance runners."""

import contextlib
import os
import signal
import subprocess
import tempfile

STAGE_TIMEOUT = 10 * 60


def run_stage(stage, command, *, env, cwd=None, capture=False):
    # An inherited pipe can keep communicate() waiting after a Windows timeout.
    output = (
        tempfile.TemporaryFile(mode="w+", encoding="utf-8")
        if capture
        else contextlib.nullcontext()
    )
    with output as stream, subprocess.Popen(
        command, cwd=cwd, env=env, stdout=stream, start_new_session=os.name != "nt"
    ) as proc:
        try:
            status = proc.wait(timeout=STAGE_TIMEOUT)
        except (subprocess.TimeoutExpired, KeyboardInterrupt) as error:
            # npm.cmd and go run can leave children holding the temporary checkout.
            if os.name == "nt":
                try:
                    subprocess.run(
                        ["taskkill.exe", "/T", "/F", "/PID", str(proc.pid)],
                        stdout=subprocess.DEVNULL,
                        stderr=subprocess.DEVNULL,
                        timeout=15,
                    )
                except (OSError, subprocess.TimeoutExpired):
                    pass
                proc.kill()
            else:
                with contextlib.suppress(ProcessLookupError):
                    os.killpg(proc.pid, signal.SIGKILL)
            if isinstance(error, KeyboardInterrupt):
                raise
            raise SystemExit(f"{stage} timed out") from None
        if status:
            raise subprocess.CalledProcessError(status, command)
        if capture:
            stream.seek(0)
            return stream.read()
