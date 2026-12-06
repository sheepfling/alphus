"""Capture child processes and stop their process groups on interruption."""

from __future__ import annotations

import os
import signal
import subprocess
import sys
from collections.abc import Sequence
from pathlib import Path

from alphus.support.platform_utils import is_windows


def _stop_process(process: subprocess.Popen[str]) -> None:
    if sys.platform == "win32":
        try:
            subprocess.run(
                ["taskkill", "/PID", str(process.pid), "/T", "/F"],
                capture_output=True,
                check=False,
                timeout=5,
            )
        except (OSError, subprocess.TimeoutExpired):
            process.kill()
        return
    try:
        os.killpg(process.pid, signal.SIGKILL)
    except ProcessLookupError:
        pass


def _stop_and_drain(process: subprocess.Popen[str]) -> tuple[str, str] | None:
    """Stop the child tree and drain captured streams without hanging."""
    _stop_process(process)
    try:
        return process.communicate(timeout=5)
    except subprocess.TimeoutExpired:
        process.kill()
        return None


def run_captured_process(
    argv: Sequence[str],
    directory: Path,
    *,
    timeout: float | None = None,
    input_text: str | None = None,
    shell: bool = False,
) -> subprocess.CompletedProcess[str]:
    """Return captured output, cleaning up the child group on timeout."""
    with subprocess.Popen(
        list(argv),
        cwd=directory,
        shell=shell,
        stdin=subprocess.PIPE if input_text is not None else None,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        start_new_session=not is_windows(),
    ) as process:
        try:
            stdout, stderr = process.communicate(input=input_text, timeout=timeout)
        except subprocess.TimeoutExpired as error:
            captured = _stop_and_drain(process)
            if captured is not None:
                # Windows' reader threads may not publish until the pipes close.
                stdout, stderr = captured
                error.stdout = stdout.encode("utf-8")
                error.stderr = stderr.encode("utf-8")
            raise
        except BaseException:
            _stop_and_drain(process)
            raise
        return subprocess.CompletedProcess(
            list(argv), process.returncode, stdout, stderr
        )
