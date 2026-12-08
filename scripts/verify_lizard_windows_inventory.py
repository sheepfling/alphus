"""Exercise the installed Alphus Lizard transport on native Windows."""

from __future__ import annotations

import json
import subprocess
import sys
from collections import Counter
from collections.abc import Sequence
from importlib.metadata import version
from pathlib import Path
from tempfile import TemporaryDirectory
from time import perf_counter

from pydantic import BaseModel, ConfigDict

from alphus.support.git import git_output
from alphus.support.platform_utils import is_windows

FILE_COUNT = 1400
WINDOWS_ARGV_LIMIT = 32767
MANIFEST_LIMIT = 1024 * 1024

POLICY = """
schema_version = 1
[files]
include = ["**/*.cpp"]
exclude = []
[checks.cyclomatic_complexity]
metric = "cyclomatic"
maximum = 10
timeout_seconds = 60
lizard_manifest_max_bytes = 1048576
files = { include = ["src/**/*.cpp"], exclude = [] }
[[checks.cyclomatic_complexity.backends]]
language = "cpp"
backend = "lizard"
variant = "standard"
version = "1.24.2"
[orchestration]
default_profile = "check"
[[orchestration.steps]]
kind = "rule"
name = "Cyclomatic"
rule = "cyclomatic-complexity"
[[orchestration.profiles]]
name = "check"
steps = ["Cyclomatic"]
"""


class InventoryBackend(BaseModel):
    """Backend coverage fields consumed by this qualification."""

    model_config = ConfigDict(strict=True)

    status: str
    actual_version: str
    selected_file_count: int
    analyzed_file_count: int


class InventoryFunction(BaseModel):
    """Function identity, repository-relative POSIX path, and native score."""

    model_config = ConfigDict(strict=True)

    path: str
    function_identity: str
    value: int


class InventoryReport(BaseModel):
    """The consumed fields of the single-backend cyclomatic report."""

    model_config = ConfigDict(strict=True)

    outcome: str
    backends: tuple[InventoryBackend]
    functions: tuple[InventoryFunction, ...]


class InventoryStep(BaseModel):
    """One profile step containing the cyclomatic report."""

    model_config = ConfigDict(strict=True)

    report: InventoryReport


class InventoryRun(BaseModel):
    """The installed CLI's single-step profile envelope."""

    model_config = ConfigDict(strict=True)

    steps: tuple[InventoryStep]


def populate(root: Path) -> dict[str, str]:
    """Create shallow, spaced Unicode paths with one known function each."""
    root.mkdir()
    git_output(root, "init", "--quiet", timeout=30)
    expected: dict[str, str] = {}
    for index in range(FILE_COUNT):
        path = (
            root
            / f"src/group {index // 100:02}/caf\u00e9 inventory entry {index:04}.cpp"
        )
        path.parent.mkdir(parents=True, exist_ok=True)
        name = f"fixture_{index:04}"
        path.write_text(
            f"int {name}(int x) {{ if (x > 0) return x; return 0; }}\n",
            encoding="utf-8",
        )
        expected[path.relative_to(root).as_posix()] = name
    return expected


def verify_legacy_launch_rejected(root: Path, files: Sequence[str]) -> int:
    """Use the old argv shape as an OS-limit control; no old install needed."""
    legacy = [
        sys.executable,
        "-m",
        "alphus.gates.source._lizard_worker",
        str(root),
        "standard",
        *files,
    ]
    units = len(subprocess.list2cmdline(legacy).encode("utf-16-le")) // 2 + 1
    if units <= WINDOWS_ARGV_LIMIT:
        raise AssertionError(f"fixture argv does not exceed the Windows limit: {units}")
    try:
        subprocess.run(legacy, cwd=root, capture_output=True, timeout=30, check=False)
    except OSError as error:
        if getattr(error, "winerror", None) != 206:
            raise
    else:
        raise AssertionError("legacy-shaped launch did not hit WinError 206")
    return units


def verify(root: Path) -> None:
    """Run the unmocked installed CLI and compare coverage and identities."""
    expected = populate(root)
    files = sorted(expected)
    argv_units = verify_legacy_launch_rejected(root, files)
    manifest = json.dumps({"files": files}, ensure_ascii=False, separators=(",", ":"))
    manifest_bytes = len(manifest.encode("utf-8"))
    if manifest_bytes > MANIFEST_LIMIT:
        raise AssertionError("fixture exceeds the selected manifest limit")
    config = root / "alphus.toml"
    config.write_text(POLICY, encoding="utf-8")
    start = perf_counter()
    run = subprocess.run(
        [
            sys.executable,
            "-m",
            "alphus",
            "--root",
            str(root),
            "--config",
            str(config),
            "--run",
            "--json",
        ],
        cwd=root,
        capture_output=True,
        encoding="utf-8",
        timeout=90,
        check=False,
    )
    if run.returncode:
        raise RuntimeError(
            f"Alphus exited {run.returncode}: {(run.stderr or run.stdout)[:500]}"
        )
    report = InventoryRun.model_validate_json(run.stdout).steps[0].report
    backend = report.backends[0]
    if (
        report.outcome != "clean"
        or backend.status != "clean"
        or backend.actual_version != "1.24.2"
        or backend.selected_file_count != FILE_COUNT
        or backend.analyzed_file_count != FILE_COUNT
    ):
        raise AssertionError("report did not establish complete clean Lizard coverage")
    rows = report.functions
    counts = Counter(row.path for row in rows)
    if counts != Counter({path: 1 for path in expected}):
        raise AssertionError("missing or duplicate function paths")
    for row in rows:
        path = row.path
        if (
            not row.function_identity.startswith(f"{path}::{expected[path]}(")
            or row.value != 2
        ):
            raise AssertionError(f"wrong function identity or score at {path}")
    print(
        json.dumps(
            {
                "alphus": version("alphus"),
                "python": sys.version.split()[0],
                "legacy_argv_utf16_units_with_nul": argv_units,
                "legacy_winerror": 206,
                "manifest_utf8_bytes": manifest_bytes,
                "lizard": backend.actual_version,
                "selected": FILE_COUNT,
                "analyzed": backend.analyzed_file_count,
                "functions": len(rows),
                "status": "clean",
                "elapsed_seconds": round(perf_counter() - start, 3),
            },
            indent=2,
        )
    )


def main() -> None:
    if not is_windows():
        raise SystemExit("Run this qualification on native Windows, not WSL.")
    with TemporaryDirectory(prefix="alphus-lizard-") as directory:
        verify(Path(directory) / "synthetic inventory")


if __name__ == "__main__":
    main()
