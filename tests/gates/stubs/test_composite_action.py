"""Exercise the shared action's actual environment setup on the host OS."""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest
import yaml


def _bash() -> str | None:
    if sys.platform != "win32":
        return shutil.which("bash")
    git = shutil.which("git")
    if git is None:
        return None
    exec_path = subprocess.check_output([git, "--exec-path"], text=True).strip()
    candidate = Path(exec_path).parents[2] / "bin" / "bash.exe"
    return str(candidate) if candidate.is_file() else None


def test_composite_exports_distinct_executable_interpreters(tmp_path: Path) -> None:
    bash = _bash()
    if bash is None:
        pytest.skip("Git Bash on Windows or Bash on POSIX is required")
    root = Path(__file__).resolve().parents[3]
    action = yaml.safe_load(
        (root / "ci/stub-quality/action.yml").read_text(encoding="utf-8")
    )
    setup = next(
        step
        for step in action["runs"]["steps"]
        if step.get("name", "").startswith("Create distinct")
    )
    runner_temp = tmp_path / "runner temp"
    runner_temp.mkdir()
    github_env = tmp_path / "github env"
    subprocess.run(
        [bash, "-e", "-c", setup["run"]],
        env={
            **os.environ,
            "RUNNER_OS": "Windows" if sys.platform == "win32" else "Linux",
            "RUNNER_TEMP": runner_temp.as_posix(),
            "GITHUB_ENV": github_env.as_posix(),
            "CHECKER_BASE": Path(sys.executable).as_posix(),
            "TARGET_BASE": Path(sys.executable).as_posix(),
        },
        check=True,
        capture_output=True,
        text=True,
    )
    assignments = dict(
        line.split("=", maxsplit=1)
        for line in github_env.read_text(encoding="utf-8").splitlines()
    )
    checker = Path(assignments["ALPHUS_CHECKER_PYTHON"])
    target = Path(assignments["ALPHUS_TARGET_PYTHON"])
    assert checker.parent.parent != target.parent.parent
    for interpreter in (checker, target):
        assert interpreter.is_file()
        subprocess.run(
            [str(interpreter), "-m", "pip", "--version"],
            check=True,
            capture_output=True,
        )
