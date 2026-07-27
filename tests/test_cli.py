"""Smoke tests for the CLI entry point."""

import re

from typer.testing import CliRunner

from s3_sentinel.cli.main import app

runner = CliRunner()


def _strip_ansi(text: str) -> str:
    """Remove ANSI escape sequences from text."""
    return re.sub(r"\x1b\[[0-9;]*m", "", text)


class TestCLI:
    """Basic CLI smoke tests."""

    def test_version_command(self) -> None:
        result = runner.invoke(app, ["version"])
        assert result.exit_code == 0
        assert "S3 Sentinel" in result.output

    def test_scan_help(self) -> None:
        result = runner.invoke(app, ["scan", "--help"])
        assert result.exit_code == 0
        output = _strip_ansi(result.output)
        assert "--profile" in output
        assert "--region" in output
        assert "--bucket" in output

    def test_no_args_shows_help(self) -> None:
        result = runner.invoke(app, [])
        # Typer exits with code 2 when no_args_is_help=True
        assert result.exit_code == 2
