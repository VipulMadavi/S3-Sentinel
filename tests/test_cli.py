"""Smoke tests for the CLI entry point."""

from typer.testing import CliRunner

from s3_sentinel.cli.main import app

runner = CliRunner()


class TestCLI:
    """Basic CLI smoke tests."""

    def test_version_command(self) -> None:
        result = runner.invoke(app, ["version"])
        assert result.exit_code == 0
        assert "S3 Sentinel" in result.output

    def test_scan_help(self) -> None:
        result = runner.invoke(app, ["scan", "--help"], color=False)
        assert result.exit_code == 0
        assert "--profile" in result.output
        assert "--region" in result.output
        assert "--bucket" in result.output

    def test_no_args_shows_help(self) -> None:
        result = runner.invoke(app, [])
        # Typer exits with code 2 when no_args_is_help=True
        assert result.exit_code == 2
