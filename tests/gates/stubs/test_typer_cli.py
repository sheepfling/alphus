from __future__ import annotations

import pytest
import typer

from alphus.gates.stubs._typer_cli import ParsedOptions, parse_options


class _ExpectedOptions(ParsedOptions):
    pass


class _DifferentOptions(ParsedOptions):
    pass


def test_parse_options_returns_the_registered_callback_value() -> None:
    app = typer.Typer()
    expected = _ExpectedOptions()

    @app.command()
    def command() -> _ExpectedOptions:
        return expected

    assert (
        parse_options(app, (), name="test-options", result_type=_ExpectedOptions)
        is expected
    )
    assert (
        parse_options(
            app, ("--help",), name="test-options", result_type=_ExpectedOptions
        )
        is None
    )


def test_parse_options_rejects_another_tools_options() -> None:
    app = typer.Typer()

    @app.command()
    def command() -> _DifferentOptions:
        return _DifferentOptions()

    with pytest.raises(RuntimeError, match="did not return its expected options"):
        parse_options(app, (), name="test-options", result_type=_ExpectedOptions)
