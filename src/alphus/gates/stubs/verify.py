"""Build and verify an installed PEP 561 stub package in a clean consumer copy."""

from __future__ import annotations

import hashlib
import os
import shutil
import subprocess
import sys
import tempfile
import time
import zipfile
from collections.abc import Mapping, MutableSequence, Sequence
from contextlib import nullcontext, redirect_stdout
from email import policy as email_policy
from email.parser import BytesParser
from pathlib import Path, PurePosixPath
from typing import Annotated, Literal

import typer
from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator

import alphus_stub_quality
from alphus.gates.stubs._typer_cli import (
    OutputMode,
    ParsedOptions,
    checker_names,
    human_usage_error,
    output_flags,
    parse_options,
    recover_json_report_argument,
)
from alphus.gates.stubs.checker_reports import FixtureReport
from alphus.gates.stubs.declarations import DeclarationReport
from alphus.gates.stubs.declarations import render_human as render_declarations
from alphus.gates.stubs.environments import (
    PythonRuntime,
    child_environment,
    probe_python,
)
from alphus.gates.stubs.typing_fixtures import render_case
from alphus.support.git import git_value
from alphus.support.python_runtime import current_python_executable
from alphus.support.source_text import read_utf8_text

ACTION_ROOT = Path(alphus_stub_quality.__file__).resolve().parent
IGNORED_BUILD_PATHS = frozenset(
    {
        ".mypy_cache",
        ".pytest_cache",
        ".ruff_cache",
        ".rumdl_cache",
        "build",
        "dist",
        "__pycache__",
        "venv",
        ".venv",
    }
)


NonEmptyString = Annotated[str, Field(min_length=1)]
MAX_RECORDED_OUTPUT = 50_000
DEFAULT_STAGE_TIMEOUT_SECONDS = 900


class VerificationConfig(BaseModel):
    """Validated, immutable consumer contract shared by installed and CI gates."""

    model_config = ConfigDict(frozen=True, extra="forbid")
    stubtest_module: NonEmptyString
    stubtest_allowlist: NonEmptyString
    positive_fixture: NonEmptyString
    negative_fixture: NonEmptyString
    declaration_check: bool = False
    api_audit_module: NonEmptyString | None = None
    api_audit_args: tuple[str, ...] = ()
    runtime_smoke_module: NonEmptyString | None = None
    runtime_distributions: tuple[NonEmptyString, ...] = ()
    negative_expected_count: Annotated[int, Field(strict=True, ge=1)] | None = None
    typing_checkers: Annotated[
        tuple[Literal["mypy", "pyright", "ty"], ...], Field(min_length=1)
    ] = ("mypy", "pyright", "ty")
    mypy_diagnostics: tuple[NonEmptyString, ...] = ()
    pyright_diagnostics: tuple[NonEmptyString, ...] = ()
    ty_diagnostics: tuple[NonEmptyString, ...] = ()

    @field_validator("typing_checkers")
    @classmethod
    def validate_checkers(cls, values: tuple[str, ...]) -> tuple[str, ...]:
        if len(values) != len(set(values)):
            raise ValueError("typing checker names must be unique")
        return values

    @field_validator("runtime_distributions")
    @classmethod
    def validate_runtime_distributions(cls, values: Sequence[str]) -> tuple[str, ...]:
        if any(
            not value.replace("-", "").replace("_", "").replace(".", "").isalnum()
            for value in values
        ):
            raise ValueError("runtime distribution names must be simple package names")
        if len(values) != len(set(values)):
            raise ValueError("runtime distribution names must be unique")
        return tuple(values)


class VerificationStage(BaseModel):
    model_config = ConfigDict(frozen=True)
    name: str
    argv: tuple[str, ...]
    exit_code: int
    elapsed: float
    error: str | None = None
    evidence: FixtureReport | DeclarationReport | None = None
    output: str = ""
    output_truncated: bool = False
    timeout_seconds: int = DEFAULT_STAGE_TIMEOUT_SECONDS


class VerificationLane(BaseModel):
    model_config = ConfigDict(frozen=True)
    name: str
    selected: bool
    status: Literal["passed", "failed", "not_run", "omitted"]


class ArtifactIdentity(BaseModel):
    model_config = ConfigDict(frozen=True)
    filename: str
    distribution: NonEmptyString
    version: NonEmptyString
    sha256: str
    size_bytes: int


class VerificationReport(BaseModel):
    """Versioned result shared by JSON stdout and the optional report file."""

    model_config = ConfigDict(frozen=True)
    schema_version: Literal[1] = 1
    kind: Literal["stub-verification"] = "stub-verification"
    checker: PythonRuntime | None = None
    target: PythonRuntime | None = None
    source_revision: str | None = None
    artifact: ArtifactIdentity | None = None
    typing_checkers: tuple[Literal["mypy", "pyright", "ty"], ...] = ()
    lanes: tuple[VerificationLane, ...] = ()
    stages: tuple[VerificationStage, ...] = ()
    passed: bool
    errors: tuple[str, ...] = ()


class VerificationOptions(BaseModel, ParsedOptions):
    model_config = ConfigDict(frozen=True)
    root: Path
    config: Path
    with_twine: bool
    target_python: str
    report: Path | None
    output: Literal["human", "json"]
    checkers: tuple[Literal["mypy", "pyright", "ty"], ...] | None

    @field_validator("checkers")
    @classmethod
    def unique_checkers(cls, values: tuple[str, ...] | None) -> tuple[str, ...] | None:
        if values is not None and len(values) != len(set(values)):
            raise ValueError("checker names must be unique")
        return values


class VerificationDocument(BaseModel):
    """Read the verification section; allow other consumer-owned sections."""

    model_config = ConfigDict(frozen=True)
    verification: VerificationConfig


def copy_ignore(_directory: str, names: Sequence[str]) -> set[str]:
    ignored = {name for name in names if name in IGNORED_BUILD_PATHS}
    ignored.update(name for name in names if name.endswith((".egg-info", ".pyc")))
    return ignored


def project_path(root: Path, value: str, *, field: str) -> Path:
    root = root.resolve()
    path = (root / value).resolve()
    try:
        path.relative_to(root)
    except ValueError as error:
        raise SystemExit(
            f"{field} must remain inside the repository: {value}"
        ) from error
    if not path.exists():
        raise SystemExit(f"{field} does not exist: {path}")
    return path


def read_config(root: Path, config_path: Path) -> VerificationConfig:
    resolved = config_path if config_path.is_absolute() else root / config_path
    try:
        return VerificationDocument.model_validate_json(
            read_utf8_text(resolved)
        ).verification
    except (OSError, ValidationError) as error:
        raise SystemExit(
            f"could not read verification config {resolved}: {error}"
        ) from error


def expand_path_arguments(
    arguments: tuple[str, ...], *, source: Path, consumer: Path
) -> list[str]:
    return [
        argument.replace("{source}", str(source)).replace("{consumer}", str(consumer))
        for argument in arguments
    ]


def _captured_text(value: str | bytes | None) -> str:
    """Decode partial timeout output regardless of subprocess text-mode behavior."""
    if isinstance(value, bytes):
        return value.decode("utf-8", errors="replace")
    return value or ""


def render_stage_evidence(evidence: FixtureReport | DeclarationReport) -> None:
    """Render the same typed result used by JSON serialization."""
    if isinstance(evidence, FixtureReport):
        for case in evidence.cases:
            render_case(case)
        for error in evidence.errors:
            print(error, file=sys.stderr)
    else:
        print(render_declarations(evidence), flush=True)


def validate_stage_selection(
    evidence: FixtureReport | DeclarationReport, arguments: Sequence[str]
) -> None:
    """Bind a child report to the exact selected checker set in its invocation."""
    if "--checkers" not in arguments:
        return
    selected: list[str] = []
    for argument in arguments[arguments.index("--checkers") + 1 :]:
        if argument.startswith("--"):
            break
        selected.append(argument)
    if tuple(selected) != evidence.checkers:
        raise ValueError("structured stage checkers disagree with requested selection")


def run_step(
    name: str,
    arguments: Sequence[str],
    cwd: Path,
    env: Mapping[str, str],
    *,
    stages: MutableSequence[VerificationStage] | None = None,
    timeout_seconds: int = DEFAULT_STAGE_TIMEOUT_SECONDS,
) -> float:
    print(f"==> {name}: {list(arguments)!r}", flush=True)
    started = time.monotonic()
    error_message = None
    output = ""
    evidence: FixtureReport | DeclarationReport | None = None
    try:
        result = subprocess.run(
            arguments,
            cwd=cwd,
            env=env,
            check=False,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout_seconds,
        )
        exit_code = result.returncode
        stdout = result.stdout or ""
        stderr = result.stderr or ""
        output = "\n".join(part for part in (stdout, stderr) if part)
        if "--output" in arguments and "json" in arguments:
            try:
                if "alphus.gates.stubs.typing_fixtures" in arguments:
                    evidence = FixtureReport.model_validate_json(stdout)
                elif "alphus.gates.stubs.declarations" in arguments:
                    evidence = DeclarationReport.model_validate_json(stdout)
                if evidence is not None:
                    validate_stage_selection(evidence, arguments)
                if evidence is not None and evidence.passed != (exit_code == 0):
                    raise ValueError(
                        "structured stage result disagrees with exit status"
                    )
            except ValueError as error:
                exit_code = 1
                error_message = f"invalid structured stage result: {error}"
        if evidence is not None:
            render_stage_evidence(evidence)
        elif stdout:
            print(stdout, end="" if stdout.endswith("\n") else "\n", flush=True)
        if stderr:
            print(
                stderr,
                end="" if stderr.endswith("\n") else "\n",
                file=sys.stderr,
                flush=True,
            )
    except subprocess.TimeoutExpired as error:
        exit_code = 124
        error_message = f"timed out after {timeout_seconds} seconds"
        stdout = _captured_text(error.stdout)
        stderr = _captured_text(error.stderr)
        output = "\n".join(part for part in (stdout, stderr) if part)
        if stdout:
            print(stdout, end="" if stdout.endswith("\n") else "\n", flush=True)
        if stderr:
            print(
                stderr,
                end="" if stderr.endswith("\n") else "\n",
                file=sys.stderr,
                flush=True,
            )
        print(f"{name}: {error_message}", file=sys.stderr, flush=True)
    except OSError as error:
        exit_code = 127
        error_message = str(error)
        print(f"{name}: could not start: {error}", file=sys.stderr, flush=True)
    elapsed = time.monotonic() - started
    print(f"{name}: exit={exit_code}, elapsed={elapsed:.2f}s", flush=True)
    if stages is not None:
        stages.append(
            VerificationStage(
                name=name,
                argv=tuple(arguments),
                exit_code=exit_code,
                elapsed=elapsed,
                error=error_message,
                evidence=evidence,
                output=output[-MAX_RECORDED_OUTPUT:],
                output_truncated=len(output) > MAX_RECORDED_OUTPUT,
                timeout_seconds=timeout_seconds,
            )
        )
    if exit_code:
        raise SystemExit(exit_code)
    return elapsed


def prepare_consumer(
    source: Path, destination: Path, settings: VerificationConfig
) -> None:
    destination.mkdir()
    path = project_path(source, settings.stubtest_allowlist, field="stubtest_allowlist")
    relative = path.relative_to(source)
    shutil.copytree(source / "tests", destination / "tests")
    target = destination / relative
    target.parent.mkdir(parents=True, exist_ok=True)
    shutil.copy2(path, target)
    shutil.copy2(source / "pyproject.toml", destination / "pyproject.toml")


def module_command(module: str, *, python: str | None = None) -> list[str]:
    if not module or any(part in {".", ".."} for part in module.split(".")):
        raise SystemExit(f"invalid Python module name: {module!r}")
    if not all(part.isidentifier() for part in module.split(".")):
        raise SystemExit(f"invalid Python module name: {module!r}")
    return [python or current_python_executable(), "-m", module]


def prepare_shared_helpers(destination: Path) -> None:
    """Copy only the pure-Python audit engines, never checker site-packages."""
    package = destination / "alphus_stub_quality"
    package.mkdir(parents=True)
    for name in (
        "__init__.py",
        "api_audit_support.py",
        "api_contracts.py",
        "runtime_audit.py",
        "py.typed",
    ):
        shutil.copy2(ACTION_ROOT / name, package / name)


def artifact_identity(wheel: Path) -> ArtifactIdentity:
    """Record the built wheel identity instead of treating a filename as provenance."""
    with zipfile.ZipFile(wheel) as archive:
        metadata_paths = sorted(
            name
            for name in archive.namelist()
            if len(PurePosixPath(name).parts) >= 2
            and PurePosixPath(name).parts[-2].endswith(".dist-info")
            and PurePosixPath(name).parts[-1] == "METADATA"
        )
        if len(metadata_paths) != 1:
            raise ValueError(
                f"expected one wheel METADATA file in {wheel.name}, "
                f"found {len(metadata_paths)}"
            )
        metadata = BytesParser(policy=email_policy.compat32).parsebytes(
            archive.read(metadata_paths[0])
        )
    distribution = metadata.get("Name")
    version = metadata.get("Version")
    if not distribution or not version:
        raise ValueError(f"wheel {wheel.name} lacks distribution name or version")
    payload = wheel.read_bytes()
    return ArtifactIdentity(
        filename=wheel.name,
        distribution=distribution,
        version=version,
        sha256=hashlib.sha256(payload).hexdigest(),
        size_bytes=len(payload),
    )


def _source_revision(root: Path) -> str | None:
    """Return the checkout revision when Git metadata is available."""
    revision = git_value(root, "rev-parse", "--verify", "HEAD")
    return revision if revision is not None and len(revision) == 40 else None


def _verification_lanes(
    settings: VerificationConfig,
    *,
    with_twine: bool,
    stages: Sequence[VerificationStage],
) -> tuple[VerificationLane, ...]:
    checker_names = (
        "mypy and Pyright"
        if settings.typing_checkers == ("mypy", "pyright")
        else ", ".join(settings.typing_checkers)
    )
    expected = (
        ("Build wheel and sdist outside the checkout", True),
        ("Checker: Twine artifact metadata", with_twine),
        ("Install built wheel into verification environment", True),
        ("Installed dependency consistency", True),
        ("Installed declaration tree", settings.declaration_check),
        ("Runtime-to-stub API audit", settings.api_audit_module is not None),
        (f"Positive and expected-negative {checker_names} fixtures", True),
        ("Stubtest runtime compatibility", True),
        ("Runtime consumer smoke", settings.runtime_smoke_module is not None),
    )
    completed = {stage.name: stage for stage in stages}
    return tuple(
        VerificationLane(
            name=name,
            selected=selected,
            status=(
                "omitted"
                if not selected
                else (
                    "not_run"
                    if name not in completed
                    else ("passed" if completed[name].exit_code == 0 else "failed")
                )
            ),
        )
        for name, selected in expected
    )


def system_exit_code(value: int | str | None) -> int:
    """Normalize CLI and stage exceptions without losing numeric exits."""
    if isinstance(value, int):
        return value
    return 0 if value is None else 1


def system_exit_reason(value: int | str | None) -> str:
    """Keep textual preflight errors while describing numeric stage exits."""
    if isinstance(value, str):
        return value
    return f"verification failed with exit {system_exit_code(value)}"


_PROGRAM = "alphus-stub-quality"
_app = typer.Typer(add_completion=False, help=__doc__)


@_app.command()
def _options(
    root: Annotated[Path, typer.Option("--root")],
    config: Annotated[Path, typer.Option("--config")] = Path("stub-quality.json"),
    with_twine: Annotated[bool, typer.Option("--with-twine")] = False,
    target_python: Annotated[str | None, typer.Option("--target-python")] = None,
    report: Annotated[Path | None, typer.Option("--report")] = None,
    output: Annotated[OutputMode, typer.Option("--output")] = "human",
    checkers: Annotated[list[str] | None, typer.Option("--checkers")] = None,
) -> VerificationOptions:
    return VerificationOptions(
        root=root,
        config=config,
        with_twine=with_twine,
        target_python=(
            target_python
            if target_python is not None
            else os.environ.get("ALPHUS_TARGET_PYTHON", current_python_executable())
        ),
        report=report,
        output=output,
        checkers=checker_names(checkers) if checkers is not None else None,
    )


def main(argv: Sequence[str] | None = None) -> int:
    arguments = list(sys.argv[1:] if argv is None else argv)
    output_requests = output_flags(arguments)
    json_output = "json" in output_requests
    reports: list[VerificationReport] = []
    options: VerificationOptions | None = None
    code = 0
    reason = ""
    try:
        with redirect_stdout(sys.stderr) if json_output else nullcontext():
            if len(output_requests) > 1:
                raise ValueError("--output must be supplied at most once")
            options = parse_options(
                _app, arguments, name=_PROGRAM, result_type=VerificationOptions
            )
            if options is None:
                return 0
            if options.report is not None:
                options.report.unlink(missing_ok=True)
            code = _run_verification(options, reports)
    except SystemExit as error:
        if not json_output:
            raise
        code = system_exit_code(error.code)
        reason = system_exit_reason(error.code)
    except (ValueError, OSError) as error:
        if not json_output:
            human_usage_error(_PROGRAM, str(error))
        code = 2
        reason = str(error)
    if code:
        if not reports:
            reports.append(VerificationReport(passed=False, errors=(reason,)))
        elif not reports[-1].errors:
            reports[-1] = reports[-1].model_copy(update={"errors": (reason,)})
    if not reports:
        return code
    if json_output:
        report = reports[-1]
        payload = report.model_dump_json(indent=2) + "\n"
        destination = options.report if options is not None else None
        if options is None:
            recovered = recover_json_report_argument(_app, arguments, name=_PROGRAM)
            destination = Path(recovered) if recovered is not None else None
        if destination is not None:
            try:
                destination.write_text(payload, encoding="utf-8")
            except OSError as error:
                code = 2
                report = report.model_copy(
                    update={
                        "passed": False,
                        "errors": (
                            *report.errors,
                            f"could not write report file: {error}",
                        ),
                    }
                )
                payload = report.model_dump_json(indent=2) + "\n"
        print(payload, end="")
    return code


def _run_verification(
    options: VerificationOptions, reports: MutableSequence[VerificationReport]
) -> int:
    root = options.root.resolve()
    settings = read_config(root, options.config)
    if options.checkers is not None:
        settings = settings.model_copy(update={"typing_checkers": options.checkers})
    checker = probe_python(current_python_executable())
    target = probe_python(
        options.target_python,
        requested_distributions=settings.runtime_distributions,
    )
    if checker.version[:2] < (3, 11):
        raise ValueError("Alphus verification requires a checker interpreter >=3.11")
    if target.version[:2] < (3, 10):
        raise ValueError("shared target audit helpers require Python >=3.10")
    if target.missing_distributions:
        raise ValueError(
            "target Python is missing configured runtime distribution(s): "
            + ", ".join(target.missing_distributions)
        )
    print("Checker runtime: " + checker.model_dump_json(), flush=True)
    print("Target runtime: " + target.model_dump_json(), flush=True)

    source_revision = _source_revision(root)
    artifact: ArtifactIdentity | None = None
    configured_paths = {
        "stubtest_allowlist": project_path(
            root, settings.stubtest_allowlist, field="stubtest_allowlist"
        ),
        "positive_fixture": project_path(
            root, settings.positive_fixture, field="positive_fixture"
        ),
        "negative_fixture": project_path(
            root, settings.negative_fixture, field="negative_fixture"
        ),
    }

    checker_env = child_environment(os.environ, checker.executable)
    stages: list[VerificationStage] = []
    passed = False

    try:
        elapsed = 0.0
        with tempfile.TemporaryDirectory(prefix="alphus-stub-quality-") as temporary:
            temp_root = Path(temporary).resolve()
            shared = temp_root / "shared"
            prepare_shared_helpers(shared)
            target_env = child_environment(
                os.environ, target.executable, shared_root=shared
            )
            source = temp_root / "source"
            dist = temp_root / "dist"
            consumer = temp_root / "consumer"
            dist.mkdir()
            shutil.copytree(root, source, ignore=copy_ignore)
            prepare_consumer(source, consumer, settings)
            positive_consumer = consumer / configured_paths[
                "positive_fixture"
            ].relative_to(root)
            negative_consumer = consumer / configured_paths[
                "negative_fixture"
            ].relative_to(root)
            consumer_allowlist = consumer / configured_paths[
                "stubtest_allowlist"
            ].relative_to(root)

            elapsed += run_step(
                "Build wheel and sdist outside the checkout",
                [
                    target.executable,
                    "-m",
                    "build",
                    "--no-isolation",
                    "--outdir",
                    str(dist),
                    str(source),
                ],
                cwd=temp_root,
                env=target_env,
                stages=stages,
            )
            wheels = sorted(dist.glob("*.whl"))
            sdists = sorted(dist.glob("*.tar.gz"))
            if len(wheels) != 1 or len(sdists) != 1:
                raise SystemExit(
                    f"Expected one wheel and one sdist in {dist}; "
                    f"found {len(wheels)} wheel(s) and {len(sdists)} sdist(s)"
                )
            artifact = artifact_identity(wheels[0])

            if options.with_twine:
                elapsed += run_step(
                    "Checker: Twine artifact metadata",
                    [
                        checker.executable,
                        "-m",
                        "twine",
                        "check",
                        str(wheels[0]),
                        str(sdists[0]),
                    ],
                    cwd=temp_root,
                    env=checker_env,
                    stages=stages,
                )

            install_env = target_env.copy()
            install_env.pop("PYTHONPATH", None)
            elapsed += run_step(
                "Install built wheel into verification environment",
                [
                    target.executable,
                    "-m",
                    "pip",
                    "install",
                    "--disable-pip-version-check",
                    "--no-deps",
                    "--no-index",
                    "--force-reinstall",
                    str(wheels[0]),
                ],
                cwd=temp_root,
                env=install_env,
                stages=stages,
            )
            elapsed += run_step(
                "Installed dependency consistency",
                [target.executable, "-m", "pip", "check"],
                cwd=consumer,
                env=target_env,
                stages=stages,
            )
            if settings.declaration_check:
                elapsed += run_step(
                    "Installed declaration tree",
                    [
                        checker.executable,
                        "-m",
                        "alphus.gates.stubs.declarations",
                        "--distribution",
                        artifact.distribution,
                        "--target-python",
                        target.executable,
                        "--checkers",
                        *settings.typing_checkers,
                        "--output",
                        "json",
                    ],
                    cwd=consumer,
                    env=checker_env,
                    stages=stages,
                )
            if settings.api_audit_module is not None:
                audit_command = module_command(
                    settings.api_audit_module, python=target.executable
                )
                audit_command.extend(
                    expand_path_arguments(
                        settings.api_audit_args, source=source, consumer=consumer
                    )
                )
                elapsed += run_step(
                    "Runtime-to-stub API audit",
                    audit_command,
                    cwd=consumer,
                    env=target_env,
                    stages=stages,
                )
            typecheck_command = [
                checker.executable,
                "-m",
                "alphus.gates.stubs.typing_fixtures",
                "--target-python",
                target.executable,
                "--python-version",
                target.minor,
                "--positive-fixture",
                str(positive_consumer),
                "--negative-fixture",
                str(negative_consumer),
                "--root",
                str(consumer),
                "--checkers",
                *settings.typing_checkers,
                "--output",
                "json",
            ]
            if settings.negative_expected_count is not None:
                typecheck_command.extend(
                    ("--expected-count", str(settings.negative_expected_count))
                )
            for diagnostic in settings.mypy_diagnostics:
                typecheck_command.extend(("--mypy-diagnostic", diagnostic))
            for diagnostic in settings.pyright_diagnostics:
                typecheck_command.extend(("--pyright-diagnostic", diagnostic))
            for diagnostic in settings.ty_diagnostics:
                typecheck_command.extend(("--ty-diagnostic", diagnostic))
            checker_names = (
                "mypy and Pyright"
                if settings.typing_checkers == ("mypy", "pyright")
                else ", ".join(settings.typing_checkers)
            )
            elapsed += run_step(
                f"Positive and expected-negative {checker_names} fixtures",
                typecheck_command,
                cwd=consumer,
                env=checker_env,
                stages=stages,
            )
            elapsed += run_step(
                "Stubtest runtime compatibility",
                [
                    target.executable,
                    "-m",
                    "mypy.stubtest",
                    "--allowlist",
                    str(consumer_allowlist),
                    settings.stubtest_module,
                ],
                cwd=consumer,
                env=target_env,
                stages=stages,
            )
            if settings.runtime_smoke_module is not None:
                elapsed += run_step(
                    "Runtime consumer smoke",
                    module_command(
                        settings.runtime_smoke_module, python=target.executable
                    ),
                    cwd=consumer,
                    env=target_env,
                    stages=stages,
                )

        passed = True
    finally:
        report = VerificationReport(
            checker=checker,
            target=target,
            source_revision=source_revision,
            artifact=artifact,
            typing_checkers=settings.typing_checkers,
            lanes=_verification_lanes(
                settings, with_twine=options.with_twine, stages=stages
            ),
            stages=tuple(stages),
            passed=passed,
        )
        reports.append(report)
        if options.report is not None and options.output != "json":
            options.report.write_text(
                report.model_dump_json(indent=2) + "\n", encoding="utf-8"
            )

    print(
        f"Target Python {target.minor} compatibility passed in "
        f"{elapsed:.2f}s of measured tool time."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
