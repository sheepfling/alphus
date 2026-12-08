"""Shared capability probes for the test suite (not Alphus runtime policy)."""

from __future__ import annotations

import sys

import pytest


@pytest.fixture(scope="session")
def native_symlink_privilege(tmp_path_factory: pytest.TempPathFactory) -> None:
    """Skip only on documented Windows privilege denial; POSIX tests run unchanged."""
    if sys.platform != "win32":
        return

    root = tmp_path_factory.mktemp("native-symlink-probe")
    file_target = root / "file-target"
    file_target.touch()
    directory_target = root / "dir-target"
    directory_target.mkdir()
    try:
        (root / "file-link").symlink_to(file_target)
        (root / "dir-link").symlink_to(directory_target, target_is_directory=True)
    except OSError as error:
        if getattr(error, "winerror", None) != 1314:
            raise
        pytest.skip("Windows denied native symlink creation (WinError 1314)")
