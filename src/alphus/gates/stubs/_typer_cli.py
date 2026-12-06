"""Typer parsing shared by the structured stub-tool entry points."""

from __future__ import annotations

from collections.abc import Sequence
from pathlib import Path
from typing import Final, Literal, NoReturn, TypeVar, cast

import typer

# Typer 0.27 vendors Click. Keep that exception boundary here, not in domain code.
from typer._click.exceptions import UsageError
from typer.main import get_command

OutputMode = Literal["human", "json"]
CheckerName = Literal["mypy", "pyright", "ty"]
CHECKER_NAMES: Final[tuple[CheckerName, ...]] = ("mypy", "pyright", "ty")


class ParsedOptions:
    """Base for typed stub-tool responses returned by Typer callbacks."""

    __slots__ = ()


_Options = TypeVar("_Options", bound=ParsedOptions)


def output_flags(arguments: Sequence[str]) -> tuple[str, ...]:
    """Find the error-rendering request even if another CLI argument fails parsing."""
    outputs: list[str] = []
    for i, token in enumerate(arguments):
        if token == "--":
            break
        if token.startswith("--output="):
            outputs.append(token.partition("=")[2])
        elif (
            token == "--output"
            and i + 1 < len(arguments)
            and not arguments[i + 1].startswith("-")
        ):
            outputs.append(arguments[i + 1])
    return tuple(outputs)


def checker_names(values: Sequence[str]) -> tuple[CheckerName, ...]:
    """Validate names without changing their caller-supplied ordering."""
    available: dict[str, CheckerName] = {name: name for name in CHECKER_NAMES}
    names: list[CheckerName] = []
    for name in values:
        if name not in available:
            raise ValueError(
                f"--checkers: invalid choice {name!r}; choose mypy, pyright, or ty"
            )
        names.append(available[name])
    return tuple(names)


def _checker_option_argv(arguments: Sequence[str]) -> list[str]:
    """Keep the existing --checkers mypy pyright syntax with a repeatable Typer option."""
    normalized: list[str] = []
    offset = 0
    while offset < len(arguments):
        token = arguments[offset]
        offset += 1
        if token == "--":
            normalized.extend(arguments[offset - 1 :])
            break
        if token != "--checkers":
            normalized.append(token)
            continue
        if offset == len(arguments) or arguments[offset].startswith("-"):
            raise ValueError("--checkers requires at least one checker name")
        while offset < len(arguments) and not arguments[offset].startswith("-"):
            normalized.append(f"--checkers={arguments[offset]}")
            offset += 1
    return normalized


def recover_json_report_argument(
    app: typer.Typer, argv: Sequence[str], *, name: str
) -> str | None:
    """Recover an explicit JSON destination without invoking the verification callback."""
    try:
        normalized = _checker_option_argv(argv)
    except ValueError:
        normalized = list(argv)
    before_separator = (
        normalized[: normalized.index("--")] if "--" in normalized else normalized[:]
    )
    command = get_command(app)
    with command.make_context(name, normalized, resilient_parsing=True) as context:
        output: object = context.params.get("output")
        destination: object = context.params.get("report")
    # The resilient Typer context supplies untyped values until this boundary.
    match output, destination:
        case "json", (str() | Path()) as report:
            text = str(report)
        case _:
            return None
    if text.startswith("-") and f"--report={text}" not in before_separator:
        return None
    return text or None


def parse_options(
    app: typer.Typer, argv: Sequence[str], *, name: str, result_type: type[_Options]
) -> _Options | None:
    """Return the typed callback result, or None after Typer prints help."""
    try:
        result: ParsedOptions | int = app(
            args=_checker_option_argv(argv), prog_name=name, standalone_mode=False
        )
    except UsageError as error:
        raise ValueError(error.format_message()) from error
    return _checked_options(result, name=name, result_type=result_type)


def _checked_options(
    result: ParsedOptions | int, *, name: str, result_type: type[_Options]
) -> _Options | None:
    if isinstance(result, ParsedOptions) and result_type in type(result).__mro__:
        return cast("_Options", result)
    if isinstance(result, int) and result == 0:
        return None
    raise RuntimeError(f"{name} did not return its expected options")


def human_usage_error(name: str, message: str) -> NoReturn:
    """Retain exit 2 and a stderr diagnostic for legacy human callers."""
    typer.echo(f"{name}: error: {message}", err=True)
    raise SystemExit(2)
