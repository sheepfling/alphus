"""Review filesystem values at recognized pyproject.toml keys."""

from __future__ import annotations

import json
import re
import shlex
import tomllib
from collections.abc import Iterable, Iterator, Mapping, Sequence
from collections.abc import Set as AbstractSet
from dataclasses import dataclass
from datetime import date, datetime, time
from enum import StrEnum
from pathlib import Path, PurePosixPath, PureWindowsPath
from types import NoneType
from typing import Final, TypeAlias, cast
from urllib.parse import unquote, urlsplit

from packaging.requirements import InvalidRequirement, Requirement
from packaging.utils import canonicalize_name

from alphus.config import QualityGateConfig
from alphus.contracts.complaints import ComplaintContract, ComplaintEntry
from alphus.contracts.findings import Finding
from alphus.contracts.rule_tags import Category, Framework, RuleTag, Scope
from alphus.plugins.builtin import FindingBuiltinFeature
from alphus.policy.base import require_policy
from alphus.policy.feature_definition import FeatureDefinition
from alphus.policy.morphology import (
    ClaimKind,
    DetectionMechanism,
    EvaluationMaturity,
    RuleMorphology,
)
from alphus.policy.repository import ConfigPathsPolicy
from alphus.support.data_access import contained_file
from alphus.support.source_text import read_utf8_text

ALPHUS_COMPLAINT_CONTRACTS: Final = (
    ComplaintContract(
        name="config-paths",
        emitters=("config-paths",),
        entries=(
            ComplaintEntry(
                emitter="config-paths",
                tag=RuleTag(
                    Scope.TOML, Framework.NONE, Category.PORTABILITY, "host-bound-path"
                ),
            ),
            ComplaintEntry(
                emitter="config-paths",
                tag=RuleTag(
                    Scope.TOML,
                    Framework.NONE,
                    Category.PORTABILITY,
                    "config-path-workspace-escape",
                ),
            ),
            ComplaintEntry(
                emitter="config-paths",
                tag=RuleTag(
                    Scope.TOML,
                    Framework.NONE,
                    Category.PORTABILITY,
                    "config-path-cross-package",
                ),
            ),
            ComplaintEntry(
                emitter="config-paths",
                tag=RuleTag(
                    Scope.TOML,
                    Framework.NONE,
                    Category.DEPENDENCIES,
                    "undeclared-local-source",
                ),
            ),
            ComplaintEntry(
                emitter="config-paths",
                tag=RuleTag(
                    Scope.TOML,
                    Framework.NONE,
                    Category.CONFIGURATION,
                    "config-path-input-unreadable",
                ),
            ),
        ),
    ),
)

ALPHUS_CHECK: Final = FeatureDefinition(
    selector="config-paths",
    policy_field="config_paths",
    policy_model=ConfigPathsPolicy,
    output_shape="findings",
    summary="Finds checkout-dependent filesystem paths in known pyproject.toml fields.",
    applies_to=("toml", "python"),
    domains=(),
    requires_files=True,
)

ALPHUS_MORPHOLOGY: Final = RuleMorphology(
    selector="config-paths",
    finding_ids=(
        RuleTag(Scope.TOML, Framework.NONE, Category.PORTABILITY, "host-bound-path"),
        RuleTag(
            Scope.TOML,
            Framework.NONE,
            Category.PORTABILITY,
            "config-path-workspace-escape",
        ),
        RuleTag(
            Scope.TOML,
            Framework.NONE,
            Category.PORTABILITY,
            "config-path-cross-package",
        ),
        RuleTag(
            Scope.TOML, Framework.NONE, Category.DEPENDENCIES, "undeclared-local-source"
        ),
        RuleTag(
            Scope.TOML,
            Framework.NONE,
            Category.CONFIGURATION,
            "config-path-input-unreadable",
        ),
    ),
    finding_contracts=("config-paths",),
    concern="configuration-path-portability",
    claim_kind=ClaimKind.RISK,
    claim="Known project configuration paths are reviewed for checkout dependence.",
    mechanisms=(DetectionMechanism.EXACT_RULE,),
    inspected_scope=("inventory-pyproject-files", "known-path-fields"),
    languages_formats=("toml",),
    evidence_kinds=("toml-key", "declared-path", "lexical-boundary"),
    evaluation_maturity=EvaluationMaturity.SYNTHETIC_ONLY,
)


_HOST, _ESCAPE, _PACKAGE, _UNDECLARED, _UNREADABLE = ALPHUS_MORPHOLOGY.finding_ids


class _Role(StrEnum):
    WORKSPACE = "workspace"
    IMPORT = "import"
    PACKAGE = "package"
    DEPENDENCY = "dependency"


@dataclass(frozen=True, slots=True)
class _PathValue:
    key: str
    value: str
    role: _Role
    local_path: str | None = None
    undeclared_source: bool = False


_BARE_KEY: Final = re.compile(r"[A-Za-z0-9_-]+")


def _key(prefix: str, key: str) -> str:
    suffix = key if _BARE_KEY.fullmatch(key) else json.dumps(key, ensure_ascii=False)
    return f"{prefix}.{suffix}"


# tomllib owns syntax validation. Keep its complete scalar domain,
# including timestamps, while exposing tables and arrays as read-only.
_TomlValue: TypeAlias = (
    str
    | bool
    | int
    | float
    | date
    | datetime
    | time
    | Mapping[str, "_TomlValue"]
    | Sequence["_TomlValue"]
    | NoneType
)
_TomlTable: TypeAlias = Mapping[str, _TomlValue]


def _table(value: _TomlValue) -> _TomlTable:
    match value:
        case Mapping():
            return cast(_TomlTable, value)
        case _:
            return {}


def _array(value: _TomlValue) -> Sequence[_TomlValue]:
    match value:
        case list() | tuple():
            return cast(Sequence[_TomlValue], value)
        case _:
            return ()


def _nested(document: _TomlTable, key: str) -> _TomlValue:
    # Only fixed, internal key paths use dotted traversal. Dynamic keys
    # are read directly and escaped separately for display.
    current: _TomlValue = document
    for part in key.split("."):
        current = _table(current).get(part)
    return current


def _scalar(key: str, value: _TomlValue, role: _Role) -> Iterator[_PathValue]:
    match value:
        case str() as text if text:
            yield _PathValue(key, text, role)
        case _:
            return


def _list_values(key: str, value: _TomlValue, role: _Role) -> Iterator[_PathValue]:
    for index, item in enumerate(_array(value)):
        yield from _scalar(f"{key}[{index}]", item, role)


def _pyright_paths(document: _TomlTable) -> Iterator[_PathValue]:
    prefix = "tool.pyright"
    settings = _table(_nested(document, prefix))
    yield from _list_values(
        f"{prefix}.extraPaths", settings.get("extraPaths"), _Role.IMPORT
    )
    for key in ("extends", "stubPath", "typeshedPath", "venvPath"):
        yield from _scalar(f"{prefix}.{key}", settings.get(key), _Role.WORKSPACE)
    for index, item in enumerate(_array(settings.get("executionEnvironments"))):
        env = _table(item)
        path = f"{prefix}.executionEnvironments[{index}]"
        # Pyright resolves both entries against the directory of its config.
        yield from _scalar(f"{path}.root", env.get("root"), _Role.WORKSPACE)
        yield from _list_values(
            f"{path}.extraPaths", env.get("extraPaths"), _Role.IMPORT
        )


def _pytest_paths(document: _TomlTable) -> Iterator[_PathValue]:
    for key in ("tool.pytest.ini_options.pythonpath", "tool.pytest.pythonpath"):
        value = _nested(document, key)
        match value:
            case str() as text:
                try:
                    # pytest uses shlex.split for the INI-style scalar list.
                    value = shlex.split(text)
                except ValueError:
                    continue  # pytest owns validation of malformed option syntax.
            case _:
                pass
        yield from _list_values(key, value, _Role.IMPORT)


def _discovery_paths(document: _TomlTable) -> Iterator[_PathValue]:
    key = "tool.setuptools.package-dir"
    for package, value in _table(_nested(document, key)).items():
        yield from _scalar(_key(key, package), value, _Role.PACKAGE)
    key = "tool.setuptools.packages.find.where"
    yield from _list_values(key, _nested(document, key), _Role.PACKAGE)
    key = "tool.hatch.build.targets.wheel.packages"
    yield from _list_values(key, _nested(document, key), _Role.PACKAGE)


def _requirement_groups(
    document: _TomlTable,
) -> Iterator[tuple[str, Sequence[_TomlValue]]]:
    for key in ("project.dependencies", "tool.uv.dev-dependencies"):
        yield key, _array(_nested(document, key))
    for key in ("project.optional-dependencies", "dependency-groups"):
        for group, items in _table(_nested(document, key)).items():
            yield _key(key, group), _array(items)


def _local_reference(value: str) -> str | None:
    if PureWindowsPath(value).drive:
        return value
    try:
        uri = urlsplit(value)
    except ValueError:
        return None
    if uri.scheme in ("file", "git+file"):
        path = unquote(uri.path)
        # Relative file URIs are not standard, and packaging versions
        # disagree on accepting them. Relative tool path fields are checked
        # independently; the packaging tool still owns malformed syntax.
        if not PurePosixPath(uri.path).is_absolute():
            return None
        return f"//{uri.netloc}{path}" if uri.netloc else path
    return value if not uri.scheme else None


def _requirements(
    document: _TomlTable,
) -> Iterator[tuple[str, str, Requirement]]:
    for group_key, values in _requirement_groups(document):
        for index, value in enumerate(values):
            match value:
                case str() as text:
                    try:
                        requirement = Requirement(text)
                    except InvalidRequirement:
                        continue  # The packaging tool owns malformed requirement reporting.
                    yield f"{group_key}[{index}]", text, requirement
                case _:
                    continue  # Includes are tables, not requirements.


def _tool_dependency_paths(
    table: _TomlTable,
    prefix: str,
    *,
    declared_names: AbstractSet[str] | None = None,
    path_keys: tuple[str, ...] = ("path",),
) -> Iterator[_PathValue]:
    for package, value in table.items():
        package_key = _key(prefix, package)
        match value:
            case list() | tuple():
                entries = (
                    (f"{package_key}[{index}]", item)
                    for index, item in enumerate(_array(value))
                )
            case _:
                entries = ((package_key, value),)
        for key, item in entries:
            for path_key in path_keys:
                path = _table(item).get(path_key)
                match path:
                    case str() as text if text:
                        yield _PathValue(
                            f"{key}.{path_key}",
                            text,
                            _Role.DEPENDENCY,
                            undeclared_source=(
                                declared_names is not None
                                and canonicalize_name(package) not in declared_names
                            ),
                        )
                    case _:
                        continue


def _dependency_paths(document: _TomlTable) -> Iterator[_PathValue]:
    declared_names: set[str] = set()
    for key, value, requirement in _requirements(document):
        declared_names.add(canonicalize_name(requirement.name))
        if requirement.url and (path := _local_reference(requirement.url)):
            yield _PathValue(key, value, _Role.DEPENDENCY, local_path=path)

    uv = "tool.uv.sources"
    workspace = _nested(document, "tool.uv.workspace")
    workspace_options = _table(workspace)
    match workspace:
        case Mapping():
            source_names = None
        case _:
            source_names = declared_names
    # Root sources can be consumed by members outside the selected inventory.
    # A missing dependency in the root manifest is not proof of non-use.
    yield from _tool_dependency_paths(
        _table(_nested(document, uv)),
        uv,
        declared_names=source_names,
        path_keys=("path", "workspace"),
    )
    for key in ("tool.poetry.dependencies", "tool.poetry.dev-dependencies"):
        yield from _tool_dependency_paths(_table(_nested(document, key)), key)
    yield from _list_values(
        "tool.uv.workspace.members", workspace_options.get("members"), _Role.WORKSPACE
    )
    prefix = "tool.poetry.group"
    for group, settings in _table(_nested(document, prefix)).items():
        yield from _tool_dependency_paths(
            _table(_table(settings).get("dependencies")),
            f"{_key(prefix, group)}.dependencies",
        )


def _paths(document: _TomlTable) -> Iterator[_PathValue]:
    yield from _pyright_paths(document)
    yield from _pytest_paths(document)
    yield from _discovery_paths(document)
    yield from _dependency_paths(document)


def _host_bound(path: str) -> bool:
    windows = PureWindowsPath(path)
    return bool(windows.anchor or windows.parts[:1] == ("~",))


def _normalize(base: PurePosixPath, value: str) -> PurePosixPath | None:
    """Resolve lexical separators and parent steps without touching the destination."""
    parts = list(base.parts)
    for part in PureWindowsPath(value).parts:
        if part == "..":
            if not parts:
                return None
            parts.pop()
        else:
            parts.append(part)
    return PurePosixPath(*parts)


def _crosses_package(
    target: PurePosixPath, package: PurePosixPath, packages: frozenset[PurePosixPath]
) -> bool:
    if not target.is_relative_to(package):
        return True
    # An import into a nested package is different from one into a local
    # subdirectory. Check ancestors rather than scanning the full inventory.
    for ancestor in (target, *target.parents):
        if ancestor == package:
            return False
        if ancestor in packages:
            return True
    return False


def _path_finding(
    item: _PathValue,
    manifest: PurePosixPath,
    workspace: PurePosixPath,
    packages: frozenset[PurePosixPath],
) -> Finding | None:
    path = item.local_path if item.local_path is not None else item.value
    package = manifest.parent
    if _host_bound(path):
        tag = _HOST
        reason = (
            "depends on an absolute, drive-relative, rooted, or home-directory path"
        )
        advice = "Use a checkout-relative path or an installed dependency."
    elif (target := _normalize(package, path)) is None or not target.is_relative_to(
        workspace
    ):
        tag = _ESCAPE
        reason = f"resolves outside workspace {workspace.as_posix()!r}"
        advice = (
            "Declare an installed dependency or keep the target inside the workspace."
        )
    elif item.role is _Role.DEPENDENCY and item.undeclared_source:
        tag = _UNDECLARED
        reason = "defines a uv path source without declaring its dependency"
        advice = "Declare the dependency in project metadata or a dependency group."
    elif item.role in (_Role.IMPORT, _Role.PACKAGE) and _crosses_package(
        target, package, packages
    ):
        tag = _PACKAGE
        reason = f"crosses the package boundary at {package.as_posix()!r}"
        advice = (
            "Declare and install the dependency instead of adding its source directory."
            if item.role is _Role.IMPORT
            else "Keep package discovery inside its owning project."
        )
    else:
        return None
    return Finding(
        rule_id=tag.rule_id,
        path=manifest.as_posix(),
        message=f"{item.key} = {item.value!r}: {reason}. {advice}",
        severity="warning",
    )


def check_config_paths(
    root: Path, paths: Iterable[Path], policy: ConfigPathsPolicy
) -> list[Finding]:
    """Review inventory-owned manifests without reading referenced paths."""
    workspace = PurePosixPath(policy.workspace_root)
    manifests = sorted(
        {
            path
            for relative in paths
            if (path := PurePosixPath(relative.as_posix())).name == "pyproject.toml"
            and not _host_bound(path.as_posix())
            and ".." not in path.parts
            and path.is_relative_to(workspace)
        }
    )
    packages = frozenset(manifest.parent for manifest in manifests)
    findings: list[Finding] = []
    for manifest in manifests:
        name = manifest.as_posix()
        try:
            path = contained_file(root, name)
            if path is None:
                raise ValueError("manifest is missing or outside the inventory root")
            document = cast(_TomlTable, tomllib.loads(read_utf8_text(path)))
        except (OSError, ValueError) as error:
            findings.append(
                Finding(
                    rule_id=_UNREADABLE.rule_id,
                    path=name,
                    message=f"Could not inspect pyproject.toml paths: {error}",
                    severity="warning",
                )
            )
            continue
        findings.extend(
            finding
            for item in _paths(document)
            if (finding := _path_finding(item, manifest, workspace, packages))
            is not None
        )
    return findings


def _resolve_policy(config: QualityGateConfig) -> ConfigPathsPolicy:
    return require_policy(config.checks.config_paths, "config_paths")


ALPHUS_FEATURE: Final = FindingBuiltinFeature(
    definition=ALPHUS_CHECK,
    morphology=ALPHUS_MORPHOLOGY,
    runner=check_config_paths,
    policy_resolver=_resolve_policy,
)
