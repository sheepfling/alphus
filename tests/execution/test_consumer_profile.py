"""Keep the documented consumer profile valid and tool ownership explicit."""

from __future__ import annotations

import json
import tomllib
from collections.abc import Sequence
from pathlib import Path

import pytest

from alphus.config import (
    CommandRunStep,
    ProseAsControlPolicy,
    RuleRunStep,
    load_config,
)
from alphus.contracts.findings import Finding
from alphus.execution.dispatch import run_builtin_rule
from alphus.gates.review import rendered_value_reparsed


@pytest.fixture
def examples_root(request: pytest.FixtureRequest) -> Path:
    """Locate published examples from pytest's repository context."""
    return Path(request.config.rootpath) / "examples"


def test_prose_as_control_example_is_scoped_and_provisional(
    examples_root: Path,
) -> None:
    config = load_config(examples_root / "review" / "prose-as-control.toml")
    assert config.files is not None
    assert config.files.include == ("src/render/*.py",)
    policy = config.checks.prose_as_control
    assert policy is not None
    assert policy.source_paths == ("src/render/*.py",)
    orchestration = config.orchestration
    assert orchestration is not None
    plan = orchestration.resolve_profile("semantic-review")
    assert plan is not None
    step = orchestration.steps[0]
    assert isinstance(step, RuleRunStep)
    assert step.rule == "prose-as-control"
    assert step.rollout == "provisional"
    consumption = config.checks.heuristic_total_consumption
    assert consumption is not None
    assert consumption.function_names == ("preserve_text",)
    assert consumption.output_contract == "preserve-unmatched-spans"
    ownership = config.checks.provenance_ownership
    assert ownership is not None
    assert ownership.ownership_basis == "exact-source-span"
    presentation = config.checks.semantic_work_presentation
    assert presentation is not None
    assert presentation.module_role == "presentation"
    normalization = config.checks.parallel_normalization
    assert normalization is not None
    assert normalization.pairs[0].output_contract == "same-output-for-same-input"


def test_rendered_feedback_is_dispatched_only_by_its_dedicated_rule(
    monkeypatch: pytest.MonkeyPatch,
    examples_root: Path,
) -> None:
    config = load_config(examples_root / "review" / "prose-as-control.toml")
    calls: list[str] = []

    def rendered_result(
        root: Path, files: Sequence[Path], policy: ProseAsControlPolicy
    ) -> list[Finding]:
        calls.append("rendered")
        return []

    monkeypatch.setattr(
        rendered_value_reparsed,
        "check_rendered_value_reparsed",
        rendered_result,
    )

    prose_findings = run_builtin_rule("prose-as-control", Path("."), (), config)
    assert prose_findings == []
    assert calls == []

    rendered_findings = run_builtin_rule(
        "rendered-value-reparsed", Path("."), (), config
    )
    assert rendered_findings == []
    assert calls == ["rendered"]


def test_starter_policy_has_one_scoped_command_and_no_global_inventory(
    examples_root: Path,
) -> None:
    config = load_config(examples_root / "starter" / "quality-gates.toml")
    assert config.files is None
    orchestration = config.orchestration
    assert orchestration is not None
    plan = orchestration.resolve_profile("check")
    assert plan is not None
    assert plan.steps == ("Markdown style",)
    step = orchestration.steps[0]
    assert isinstance(step, CommandRunStep)
    assert step.files is not None
    assert step.fix_argv == ("rumdl", "fmt", "{files}")


def test_pytest_style_example_uses_native_ruff_on_test_inventory() -> None:
    config = load_config(Path("examples/python/pytest-style.toml"))
    orchestration = config.orchestration
    assert orchestration is not None
    plan = orchestration.resolve_profile("pytest-style")
    assert plan is not None
    step = orchestration.steps[0]
    assert isinstance(step, CommandRunStep)
    assert step.argv == (
        "{python}",
        "-m",
        "ruff",
        "check",
        "--select",
        "PT",
        "--target-version",
        "py311",
        "{files}",
    )
    assert step.files is not None
    assert step.files.include == ("tests/**/*.py",)
    assert step.files.exclude == ("tests/fixtures/**",)
    assert step.rollout == "provisional"


def test_markdown_example_pairs_two_fixers_without_duplicate_missing_links(
    examples_root: Path,
) -> None:
    config = load_config(examples_root / "markdown" / "quality-gates.toml")
    assert config.files is None
    orchestration = config.orchestration
    assert orchestration is not None
    plan = orchestration.resolve_profile("check")
    assert plan is not None
    assert plan.steps == ("Markdown style", "Markdown links and graph")
    assert all(
        isinstance(step, CommandRunStep) and step.fix_argv
        for step in orchestration.steps
    )
    mdrepo_config = tomllib.loads(
        (examples_root / "markdown" / "mdrepo.toml").read_text(encoding="utf-8")
    )
    assert mdrepo_config["orphans"]["roots"] == ["README.md"]
    assert not mdrepo_config.get("links", {}).get("check-missing-targets", False)


def test_manual_matrix_kernel_example_is_scoped_and_provisional() -> None:
    config = load_config(Path("examples/numerics/manual-matrix-kernels.toml"))
    assert config.files is not None
    assert config.files.include == (
        "src/numerics/*.py",
        "src/geometry/*.py",
        "tests/fixtures/numerics/manual_euler_matrix.py",
    )
    policy = config.checks.manual_matrix_kernels
    assert policy is not None
    assert policy.source_paths == ("src/numerics/*.py",)
    elimination_policy = config.checks.manual_elimination
    assert elimination_policy is not None
    assert elimination_policy.function_names == ("invert_matrix",)
    assert elimination_policy.matrix_name == "matrix"
    churn_policy = config.checks.array_representation_churn
    assert churn_policy is not None
    assert churn_policy.loop_contracts[0].path == "src/numerics/kernels.py"
    assert churn_policy.loop_contracts[0].function == "process_batches"
    assert churn_policy.loop_contracts[0].array_variable == "batch"
    normalization_policy = config.checks.manual_quaternion_normalization
    assert normalization_policy is not None
    assert normalization_policy.components == ("w", "x", "y", "z")
    assert normalization_policy.rotation_consumer_helpers == ("Rotation.from_quat",)
    inversion_policy = config.checks.manual_quaternion_inversion
    assert inversion_policy is not None
    assert inversion_policy.components == ("w", "x", "y", "z")
    vector_rotation_policy = config.checks.manual_quaternion_vector_rotation
    assert vector_rotation_policy is not None
    assert vector_rotation_policy.vector_components == ("vx", "vy", "vz")
    assert vector_rotation_policy.multiplication_helpers == ("multiply",)
    matrix_policy = config.checks.manual_quaternion_matrix_conversion
    assert matrix_policy is not None
    assert matrix_policy.convention == "active-column-scalar-first"
    frame_policy = config.checks.ecef_enu_transform
    assert frame_policy is not None
    assert frame_policy.source_frame == "ECEF"
    assert frame_policy.destination_frame == "ENU"
    assert frame_policy.operation == "displacement-vector"
    assert frame_policy.reference_ellipsoid == "WGS84"
    assert "pyproj.Transformer.from_pipeline" in frame_policy.preferred_helpers[0]
    ned_matrix_policy = config.checks.ecef_ned_matrix_transform
    assert ned_matrix_policy is not None
    assert ned_matrix_policy.destination_frame == "NED"
    assert ned_matrix_policy.axis_order == "north-east-down"
    assert ned_matrix_policy.vector_orientation == "column"
    assert ned_matrix_policy.output_shape == "matrix3x3"
    assert "pyproj.Transformer.from_pipeline" in ned_matrix_policy.preferred_helpers[0]
    ned_basis_policy = config.checks.ned_basis_vectors
    assert ned_basis_policy is not None
    assert ned_basis_policy.latitude_type == "geodetic"
    assert ned_basis_policy.output_representation == "basis3"
    assert ned_basis_policy.destination_frame == "GEODETIC_HORIZON"
    assert "pyproj.Transformer.from_pipeline" in ned_basis_policy.preferred_helpers[0]
    orchestration = config.orchestration
    assert orchestration is not None
    plan = orchestration.resolve_profile("numerical-review")
    assert plan is not None
    step = orchestration.steps[0]
    assert isinstance(step, RuleRunStep)
    assert step.rule == "manual-matrix-kernels"
    assert step.rollout == "provisional"
    assert "Quaternion product review" in plan.steps
    assert "Quaternion normalization review" in plan.steps
    assert "Quaternion inversion review" in plan.steps
    assert "Quaternion vector rotation review" in plan.steps
    assert "Quaternion matrix conversion review" in plan.steps
    euler_policy = config.checks.euler_rotation_matrix
    assert euler_policy is not None
    assert euler_policy.angles == ("yaw", "pitch", "roll")
    assert euler_policy.trig_symbols == ("cy", "sy", "cp", "sp", "cr", "sr")
    assert "Euler rotation matrix review" in plan.steps
    assert "ECEF to ENU transform review" in plan.steps
    assert "ECEF to NED matrix review" in plan.steps
    assert "Manual elimination review" in plan.steps


def test_consumer_example_composes_portable_rules_and_native_tools(
    examples_root: Path,
) -> None:
    config = load_config(examples_root / "consumer" / "quality-gates.toml")
    orchestration = config.orchestration
    assert orchestration is not None
    profile = orchestration.resolve_profile("check")
    assert profile is not None
    steps = {step.name: step for step in orchestration.steps}

    assert len(profile.steps) == 17
    assert [steps[name].kind for name in profile.steps[:7]] == ["rule"] * 7
    assert all(steps[name].kind == "command" for name in profile.steps[7:])
    assert isinstance(steps["Python structure"], RuleRunStep)
    assert isinstance(steps["Markdown links and graph"], CommandRunStep)
    assert steps["Markdown links and graph"].argv == (
        "{python}",
        "-m",
        "mdrepo",
        "--root",
        "{root}",
        "--config",
        "{root}/mdrepo.toml",
        "check",
        "{files}",
    )
    assert steps["Markdown links and graph"].fix_argv is not None
    assert steps["Markdown links and graph"].fix_argv[-2:] == ("fix", "{files}")
    assert steps["Markdown links and graph"].files is not None

    markdown = steps["Markdown style"]
    assert isinstance(markdown, CommandRunStep)
    assert markdown.argv == (
        "rumdl",
        "check",
        "--no-cache",
        "{files}",
    )
    assert markdown.fix_argv == ("rumdl", "fmt", "{files}")
    assert markdown.files is not None
    assert markdown.files.include == ("**/*.[mM][dD]", "*.[mM][dD]")

    assert steps["Python lint"].argv == (
        "{python}",
        "-m",
        "ruff",
        "check",
        "--force-exclude",
        "{files}",
    )
    assert steps["Python lint"].fix_argv == (
        "{python}",
        "-m",
        "ruff",
        "check",
        "--fix",
        "--force-exclude",
        "{files}",
    )
    assert "--force-exclude" in steps["Python format"].argv
    assert "--force-exclude" in steps["Python format"].fix_argv
    assert steps["Python types"].argv == (
        "pyright",
        "--pythonpath",
        "{python}",
        "src",
        "tests",
    )
    assert steps["Python tests"].argv == (
        "{python}",
        "-m",
        "pytest",
        "tests",
        "-q",
    )


def test_consumer_documentation_profile_has_only_native_doc_owners(
    examples_root: Path,
) -> None:
    config = load_config(examples_root / "consumer" / "quality-gates.toml")
    orchestration = config.orchestration
    assert orchestration is not None
    profile = orchestration.resolve_profile("docs")
    assert profile is not None
    assert profile.steps == ("Markdown style", "Markdown links and graph")


def test_consumer_data_formats_have_separate_profiles_with_format_fixers(
    examples_root: Path,
) -> None:
    config = load_config(examples_root / "consumer" / "quality-gates.toml")
    orchestration = config.orchestration
    assert orchestration is not None
    toml = orchestration.resolve_profile("toml")
    json_profile = orchestration.resolve_profile("json")
    check = orchestration.resolve_profile("check")

    assert toml is not None and toml.steps == ("TOML syntax", "TOML format")
    assert json_profile is not None and json_profile.steps == (
        "JSON syntax",
        "JSON format",
    )
    assert check is not None
    assert all(name in check.steps for name in (*toml.steps, *json_profile.steps))
    steps = {step.name: step for step in orchestration.steps}
    assert isinstance(steps["TOML format"], CommandRunStep)
    assert steps["TOML format"].fix_argv == ("taplo", "fmt", "{files}")
    assert isinstance(steps["JSON format"], CommandRunStep)
    assert steps["JSON format"].fix_argv == (
        "npm",
        "exec",
        "--no",
        "--",
        "prettier",
        "--write",
        "{files}",
    )
    assert steps["TOML syntax"].fix_argv is None
    assert steps["JSON syntax"].fix_argv is None


def test_consumer_policy_path_is_independent_of_working_directory(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, examples_root: Path
) -> None:
    monkeypatch.chdir(tmp_path)
    assert (
        load_config(examples_root / "consumer" / "quality-gates.toml").orchestration
        is not None
    )


def test_pdf_example_checks_one_explicit_artifact_provisionally() -> None:
    navigation_contract = Path("examples/documents/pdf-navigation-contract.json")
    source_map = Path("examples/documents/pdf-navigation-source-map.json")
    assert navigation_contract.is_file()
    assert source_map.is_file()
    contract = json.loads(navigation_contract.read_text(encoding="utf-8"))
    assert Path(contract["source_evidence"]) == source_map
    assert r"\section{Overview}\label{sec:overview}" in Path(
        "examples/documents/report.tex"
    ).read_text(encoding="utf-8")

    config = load_config(Path("examples/documents/pdf-structural-check.toml"))
    orchestration = config.orchestration
    assert orchestration is not None
    plan = orchestration.resolve_profile("pdf-structure")
    assert plan is not None
    assert plan.steps == (
        "LaTeX report build",
        "LaTeX final log evidence",
        "PDF structural check",
        "PDF navigation contract",
        "PDF delivery portability",
    )
    build, final_log, structure, portability, navigation = orchestration.steps
    assert isinstance(build, CommandRunStep)
    assert build.argv == (
        "latexmk",
        "-pdf",
        "-g",
        "-Werror",
        "-outdir=build",
        "-interaction=nonstopmode",
        "-halt-on-error",
        "-file-line-error",
        "examples/documents/report.tex",
    )
    assert build.timeout_seconds == 600
    assert Path("examples/documents/report.tex").is_file()
    assert isinstance(final_log, CommandRunStep)
    assert final_log.argv == (
        "{python}",
        "scripts/check_latex_final_log.py",
        "build/report.log",
        "build/report.pdf",
    )
    assert isinstance(structure, CommandRunStep)
    step = structure
    assert isinstance(step, CommandRunStep)
    assert step.argv == ("qpdf", "--check", "build/report.pdf")
    assert step.files is None
    assert step.rollout == "provisional"
    assert step.timeout_seconds == 60
    assert isinstance(portability, CommandRunStep)
    assert portability.argv == (
        "{python}",
        "scripts/check_pdf_portability.py",
        "build/report.pdf",
        "examples/documents/pdf-delivery-contract.json",
    )
    assert portability.rollout == "provisional"
    assert isinstance(navigation, CommandRunStep)
    assert navigation.argv == (
        "{python}",
        "scripts/check_pdf_navigation.py",
        "build/report.pdf",
        "examples/documents/pdf-navigation-contract.json",
    )
    assert navigation.rollout == "provisional"
