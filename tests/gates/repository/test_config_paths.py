"""Synthetic pyproject fixtures for the configuration-path review."""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path
from textwrap import dedent

import pytest
from pydantic import ValidationError

from alphus.gates.repository.config_paths import check_config_paths
from alphus.plugins.builtin_registry import builtin_check_entry_points
from alphus.policy.repository import ConfigPathsPolicy


def _write(root: Path, name: str, text: str) -> Path:
    relative = Path(name)
    path = root / relative
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(dedent(text), encoding="utf-8")
    return relative


@pytest.mark.parametrize("root", ["/tmp", "C:/work", "../repo", r"foo\bar"])
def test_workspace_policy_requires_repository_relative_path(root: str) -> None:
    with pytest.raises(ValidationError):
        ConfigPathsPolicy(workspace_root=root)


@pytest.mark.parametrize(
    "path",
    ["/opt/src", r"C:\work\dep", "C:src", r"\src", r"\\host\share\src", "~/projects"],
)
def test_same_host_bound_diagnostic_for_both_path_flavors(
    tmp_path: Path, path: str
) -> None:
    config = _write(
        tmp_path, "pyproject.toml", f"[tool.pyright]\nextraPaths = ['{path}']\n"
    )
    (finding,) = check_config_paths(tmp_path, [config], ConfigPathsPolicy())
    assert finding.rule_id == "alphus/toml/none/portability/host-bound-path"
    assert finding.message.startswith(f"tool.pyright.extraPaths[0] = {path!r}:")
    assert finding.line is None
    assert finding.severity == "warning"


def test_workspace_boundaries_and_tool_path_bases(tmp_path: Path) -> None:
    project = _write(
        tmp_path,
        "workspace/apps/client/pyproject.toml",
        r"""
        [tool.pyright]
        extraPaths = ["src/../generated", "../shared/src", "../../../workspace-copy/src",
                      '..\..\..\third-party', "../../apps/./client/src"]
        unrelated = "../not-a-path"

        [[tool.pyright.executionEnvironments]]
        root = "../shared"
        extraPaths = ["src", "../shared/src"]

        [[tool.pyright.executionEnvironments]]
        root = "../../../checkout-only"
        """,
    )
    shared = _write(tmp_path, "workspace/apps/shared/pyproject.toml", "")
    other = _write(
        tmp_path, "elsewhere/pyproject.toml", "[tool.pyright]\nextraPaths=['/opt']"
    )
    findings = check_config_paths(
        tmp_path,
        [project, shared, other],
        ConfigPathsPolicy(workspace_root="workspace"),
    )
    assert {finding.path for finding in findings} == {project.as_posix()}
    assert {
        (
            finding.message.split(" = ", 1)[0],
            finding.tag.complaint,
        )
        for finding in findings
    } == {
        ("tool.pyright.extraPaths[1]", "config-path-cross-package"),
        ("tool.pyright.extraPaths[2]", "config-path-workspace-escape"),
        ("tool.pyright.extraPaths[3]", "config-path-workspace-escape"),
        (
            "tool.pyright.executionEnvironments[0].extraPaths[1]",
            "config-path-cross-package",
        ),
        ("tool.pyright.executionEnvironments[1].root", "config-path-workspace-escape"),
    }


def test_package_discovery_and_pytest_include_only_known_fields(tmp_path: Path) -> None:
    project = _write(
        tmp_path,
        "pyproject.toml",
        """
        [project]
        description = "../packages/nested/src"
        [tool.pytest]
        pythonpath = ["src", "packages/nested/src"]
        [tool.pytest.ini_options]
        pythonpath = 'src "../missing folder"'
        [tool.setuptools.package-dir]
        "" = "src"
        "other.cool" = "packages/nested/src"
        [tool.setuptools.packages.find]
        where = ["../packages"]
        include = ["../not-a-path"]
        [tool.hatch.build.targets.wheel]
        packages = ["packages/nested/src"]
        """,
    )
    nested = _write(tmp_path, "packages/nested/pyproject.toml", "")
    findings = check_config_paths(tmp_path, [project, nested], ConfigPathsPolicy())
    assert [finding.message.split(" = ", 1)[0] for finding in findings] == [
        "tool.pytest.ini_options.pythonpath[1]",
        "tool.pytest.pythonpath[1]",
        'tool.setuptools.package-dir."other.cool"',
        "tool.setuptools.packages.find.where[0]",
        "tool.hatch.build.targets.wheel.packages[0]",
    ]
    assert "missing folder" in findings[0].message


def test_declared_monorepo_dependencies_and_explicit_local_urls(tmp_path: Path) -> None:
    config = _write(
        tmp_path,
        "packages/client/pyproject.toml",
        """
        [project]
        dependencies = ["shared-pkg", "core @ ../core",
                        "remote @ https://example.org/dep.whl",
                        "invalid-uri @ file:..%2F..%2F..%2Foutside",
                        "local @ file:///C:/build/dep.whl",
                        "posix @ file:///opt/shared%20files/dep.whl"]
        [project.optional-dependencies]
        dev = ["Windows/Not-Requirement", "normalized-name"]
        [dependency-groups]
        lint = ["lint-dep", {include-group = "dev"}]
        [tool.uv.sources]
        Shared_Pkg = { workspace = true }
        normalized_name = [{path = "../tools"}, {path = "../tools-win"}]
        "lint-dep" = { path = "../lint" }
        stale = { path = "../missing" }
        [tool.poetry.dependencies]
        stable = { path = "../stable", develop = true }
        [tool.poetry.group.docs.dependencies]
        doclib = { path = "../../../internal" }
        """,
    )
    findings = check_config_paths(tmp_path, [config], ConfigPathsPolicy())
    assert [
        (item.message.split(" = ", 1)[0], item.tag.complaint) for item in findings
    ] == [
        ("project.dependencies[4]", "host-bound-path"),
        ("project.dependencies[5]", "host-bound-path"),
        ("tool.uv.sources.stale.path", "undeclared-local-source"),
        (
            "tool.poetry.group.docs.dependencies.doclib.path",
            "config-path-workspace-escape",
        ),
    ]


def test_malformed_selected_manifest_is_distinct_and_other_toml_is_ignored(
    tmp_path: Path,
) -> None:
    invalid = _write(tmp_path, "pyproject.toml", "[project\nname = 'bad'\n")
    irrelevant = _write(tmp_path, "pyright.toml", "[tool.pyright]\nextraPaths=['/opt']")
    absolute = tmp_path / "outside" / "pyproject.toml"
    (finding,) = check_config_paths(
        tmp_path, [invalid, irrelevant, absolute, invalid], ConfigPathsPolicy()
    )
    assert finding.path == "pyproject.toml"
    assert finding.tag.complaint == "config-path-input-unreadable"


def test_cli_registered_opt_in_and_uses_git_inventory(tmp_path: Path) -> None:
    subprocess.run(
        ["git", "init", "-q", str(tmp_path)], check=True, capture_output=True
    )
    _write(
        tmp_path,
        "quality-gates.toml",
        """
        schema_version = 1
        [files]
        include = ["**/pyproject.toml"]
        exclude = ["ignored/**"]
        [checks.config_paths]
        """,
    )
    config = _write(
        tmp_path, "pyproject.toml", "[tool.pyright]\nextraPaths = ['../other/src']"
    )
    _write(tmp_path, "ignored/pyproject.toml", "[tool.pyright]\nextraPaths = ['/opt']")
    assert builtin_check_entry_points()["config-paths"].value == (
        "alphus.gates.repository.config_paths:ALPHUS_FEATURE"
    )
    run = subprocess.run(
        [
            sys.executable,
            "-m",
            "alphus",
            "--root",
            str(tmp_path),
            "--config",
            "quality-gates.toml",
            "--rule",
            "config-paths",
            "--json",
        ],
        check=True,
        capture_output=True,
        text=True,
    )
    assert json.loads(run.stdout) == [
        {
            "rule_id": "alphus/toml/none/portability/config-path-workspace-escape",
            "path": config.as_posix(),
            "line": None,
            "severity": "warning",
            "message": (
                "tool.pyright.extraPaths[0] = '../other/src': resolves outside workspace '.'. "
                "Declare an installed dependency or keep the target inside the workspace."
            ),
        }
    ]


def test_uv_workspace_sources_can_be_inherited_but_must_be_contained(
    tmp_path: Path,
) -> None:
    root = _write(
        tmp_path,
        "pyproject.toml",
        """
        [tool.uv.workspace]
        members = ["packages/*", "../other-checkout/*"]
        [tool.uv.sources]
        shared = { path = "vendor/shared" }
        external = { workspace = "../other-checkout" }
        ordinary = { workspace = true }
        """,
    )
    member = _write(
        tmp_path,
        "packages/client/pyproject.toml",
        """
        [project]
        dependencies = ["shared"]
        [tool.uv.sources]
        missing = { workspace = "../../vendor" }
        """,
    )
    findings = check_config_paths(tmp_path, [root, member], ConfigPathsPolicy())
    assert {
        (item.path, item.message.split(" = ", 1)[0], item.tag.complaint)
        for item in findings
    } == {
        (
            root.as_posix(),
            "tool.uv.sources.external.workspace",
            "config-path-workspace-escape",
        ),
        (
            root.as_posix(),
            "tool.uv.workspace.members[1]",
            "config-path-workspace-escape",
        ),
        (
            member.as_posix(),
            "tool.uv.sources.missing.workspace",
            "undeclared-local-source",
        ),
    }
