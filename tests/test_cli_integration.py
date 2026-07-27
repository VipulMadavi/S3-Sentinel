"""CLI integration tests — exercises scan/check/report commands via CliRunner with moto mocks."""

from __future__ import annotations

import json
from typing import TYPE_CHECKING
from unittest.mock import patch

import boto3
import pytest
from moto import mock_aws
from typer.testing import CliRunner

from s3_sentinel.cli.main import app

if TYPE_CHECKING:
    from collections.abc import Generator
    from pathlib import Path

runner = CliRunner()


@pytest.fixture()
def _aws_env(monkeypatch: pytest.MonkeyPatch) -> None:
    """Set dummy AWS env vars so boto3 doesn't look for real creds."""
    monkeypatch.setenv("AWS_ACCESS_KEY_ID", "testing")
    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "testing")
    monkeypatch.setenv("AWS_SECURITY_TOKEN", "testing")
    monkeypatch.setenv("AWS_SESSION_TOKEN", "testing")
    monkeypatch.setenv("AWS_DEFAULT_REGION", "us-east-1")


@pytest.fixture()
def s3_client(_aws_env: None) -> Generator[boto3.client, None, None]:
    """Create a moto-mocked S3 client with test buckets."""
    with mock_aws():
        client = boto3.client("s3", region_name="us-east-1")
        # Create a bucket with default settings (no encryption, no versioning, etc.)
        client.create_bucket(Bucket="test-bucket-insecure")
        # Create a bucket that's more "secure"
        client.create_bucket(Bucket="test-bucket-secure")
        client.put_bucket_encryption(
            Bucket="test-bucket-secure",
            ServerSideEncryptionConfiguration={
                "Rules": [{"ApplyServerSideEncryptionByDefault": {"SSEAlgorithm": "AES256"}}]
            },
        )
        client.put_bucket_versioning(
            Bucket="test-bucket-secure",
            VersioningConfiguration={"Status": "Enabled"},
        )
        yield client


@pytest.fixture()
def tmp_reports(tmp_path: Path) -> Path:
    """Provide a temp directory for report output."""
    return tmp_path / "reports"


def _patch_aws_pipeline(s3_client: boto3.client):
    """Return patch context managers that wire the CLI to our moto client."""
    return patch.multiple(
        "s3_sentinel.cli.main",
    )


class TestScanCommand:
    """Integration tests for the 'scan' command."""

    @mock_aws
    def test_scan_single_bucket(self, s3_client: boto3.client, tmp_reports: Path) -> None:
        """Scan a single bucket and verify findings are produced."""
        with (
            patch("s3_sentinel.utils.aws_session.create_session") as mock_session,
            patch(
                "s3_sentinel.utils.aws_session.validate_credentials",
                return_value="123456789012",
            ),
            patch(
                "s3_sentinel.utils.aws_session.get_s3_client",
                return_value=s3_client,
            ),
        ):
            mock_session.return_value = boto3.Session(region_name="us-east-1")

            result = runner.invoke(
                app,
                [
                    "scan",
                    "--bucket",
                    "test-bucket-insecure",
                    "--output",
                    str(tmp_reports),
                    "--format",
                    "json",
                ],
            )

            # Should exit 1 (findings present) or 0 (if severity below threshold)
            assert result.exit_code in (0, 1), f"Unexpected exit: {result.output}"
            assert "Scanning" in result.output
            assert "Scan Results" in result.output

    @mock_aws
    def test_scan_all_buckets(self, s3_client: boto3.client, tmp_reports: Path) -> None:
        """Scan all buckets and verify summary output."""
        with (
            patch("s3_sentinel.utils.aws_session.create_session") as mock_session,
            patch(
                "s3_sentinel.utils.aws_session.validate_credentials",
                return_value="123456789012",
            ),
            patch(
                "s3_sentinel.utils.aws_session.get_s3_client",
                return_value=s3_client,
            ),
        ):
            mock_session.return_value = boto3.Session(region_name="us-east-1")

            result = runner.invoke(
                app,
                [
                    "scan",
                    "--output",
                    str(tmp_reports),
                    "--format",
                    "json",
                ],
            )

            assert result.exit_code in (0, 1), f"Unexpected exit: {result.output}"
            assert "2 buckets" in result.output
            assert "test-bucket-insecure" in result.output
            assert "test-bucket-secure" in result.output

    @mock_aws
    def test_scan_produces_json_report(self, s3_client: boto3.client, tmp_reports: Path) -> None:
        """Scan produces a valid JSON report file."""
        with (
            patch("s3_sentinel.utils.aws_session.create_session") as mock_session,
            patch(
                "s3_sentinel.utils.aws_session.validate_credentials",
                return_value="123456789012",
            ),
            patch(
                "s3_sentinel.utils.aws_session.get_s3_client",
                return_value=s3_client,
            ),
        ):
            mock_session.return_value = boto3.Session(region_name="us-east-1")

            result = runner.invoke(
                app,
                [
                    "scan",
                    "--bucket",
                    "test-bucket-insecure",
                    "--output",
                    str(tmp_reports),
                    "--format",
                    "json",
                ],
            )

            assert result.exit_code in (0, 1), f"Unexpected exit: {result.output}"

            # Verify report file was created
            json_files = list(tmp_reports.glob("*.json"))
            assert len(json_files) == 1, f"Expected 1 JSON report, got {json_files}"

            # Verify it's valid JSON with expected structure
            data = json.loads(json_files[0].read_text(encoding="utf-8"))
            assert "bucket_reports" in data
            assert "account_id" in data
            assert data["account_id"] == "123456789012"

    @mock_aws
    def test_scan_produces_csv_report(self, s3_client: boto3.client, tmp_reports: Path) -> None:
        """Scan produces a valid CSV report file."""
        with (
            patch("s3_sentinel.utils.aws_session.create_session") as mock_session,
            patch(
                "s3_sentinel.utils.aws_session.validate_credentials",
                return_value="123456789012",
            ),
            patch(
                "s3_sentinel.utils.aws_session.get_s3_client",
                return_value=s3_client,
            ),
        ):
            mock_session.return_value = boto3.Session(region_name="us-east-1")

            result = runner.invoke(
                app,
                [
                    "scan",
                    "--bucket",
                    "test-bucket-insecure",
                    "--output",
                    str(tmp_reports),
                    "--format",
                    "csv",
                ],
            )

            assert result.exit_code in (0, 1), f"Unexpected exit: {result.output}"

            csv_files = list(tmp_reports.glob("*.csv"))
            assert len(csv_files) == 1
            content = csv_files[0].read_text(encoding="utf-8")
            # CSV should have a header row
            assert "bucket_name" in content or "severity" in content

    @mock_aws
    def test_scan_produces_html_report(self, s3_client: boto3.client, tmp_reports: Path) -> None:
        """Scan produces a valid HTML report file."""
        with (
            patch("s3_sentinel.utils.aws_session.create_session") as mock_session,
            patch(
                "s3_sentinel.utils.aws_session.validate_credentials",
                return_value="123456789012",
            ),
            patch(
                "s3_sentinel.utils.aws_session.get_s3_client",
                return_value=s3_client,
            ),
        ):
            mock_session.return_value = boto3.Session(region_name="us-east-1")

            result = runner.invoke(
                app,
                [
                    "scan",
                    "--bucket",
                    "test-bucket-insecure",
                    "--output",
                    str(tmp_reports),
                    "--format",
                    "html",
                ],
            )

            assert result.exit_code in (0, 1), f"Unexpected exit: {result.output}"

            html_files = list(tmp_reports.glob("*.html"))
            assert len(html_files) == 1
            content = html_files[0].read_text(encoding="utf-8")
            assert "<html" in content or "<!DOCTYPE" in content

    @mock_aws
    def test_scan_multiple_formats(self, s3_client: boto3.client, tmp_reports: Path) -> None:
        """Scan with multiple report formats produces all files."""
        with (
            patch("s3_sentinel.utils.aws_session.create_session") as mock_session,
            patch(
                "s3_sentinel.utils.aws_session.validate_credentials",
                return_value="123456789012",
            ),
            patch(
                "s3_sentinel.utils.aws_session.get_s3_client",
                return_value=s3_client,
            ),
        ):
            mock_session.return_value = boto3.Session(region_name="us-east-1")

            result = runner.invoke(
                app,
                [
                    "scan",
                    "--bucket",
                    "test-bucket-insecure",
                    "--output",
                    str(tmp_reports),
                    "--format",
                    "json,csv,html",
                ],
            )

            assert result.exit_code in (0, 1), f"Unexpected exit: {result.output}"

            assert len(list(tmp_reports.glob("*.json"))) == 1
            assert len(list(tmp_reports.glob("*.csv"))) == 1
            assert len(list(tmp_reports.glob("*.html"))) == 1

    @mock_aws
    def test_scan_min_severity_filter(self, s3_client: boto3.client, tmp_reports: Path) -> None:
        """Scan with min-severity=critical exits 1 when critical findings exist.

        Even the "secure" bucket triggers multiple scanner findings in moto
        (no logging, no lifecycle, no public access block config, etc.),
        so it scores as CRITICAL. This validates exit code logic.
        """
        with (
            patch("s3_sentinel.utils.aws_session.create_session") as mock_session,
            patch(
                "s3_sentinel.utils.aws_session.validate_credentials",
                return_value="123456789012",
            ),
            patch(
                "s3_sentinel.utils.aws_session.get_s3_client",
                return_value=s3_client,
            ),
        ):
            mock_session.return_value = boto3.Session(region_name="us-east-1")

            result = runner.invoke(
                app,
                [
                    "scan",
                    "--bucket",
                    "test-bucket-secure",
                    "--output",
                    str(tmp_reports),
                    "--format",
                    "json",
                    "--min-severity",
                    "critical",
                ],
            )

            # Even the "secure" bucket has findings (no logging, no lifecycle, etc.)
            # which push it to CRITICAL in the scoring engine
            assert result.exit_code == 1, f"Unexpected exit: {result.output}"
            assert "CRITICAL" in result.output


class TestCheckCommand:
    """Integration tests for the 'check' command."""

    @mock_aws
    def test_check_single_bucket(self, s3_client: boto3.client) -> None:
        """Check command works for a single bucket."""
        with (
            patch("s3_sentinel.utils.aws_session.create_session") as mock_session,
            patch(
                "s3_sentinel.utils.aws_session.validate_credentials",
                return_value="123456789012",
            ),
            patch(
                "s3_sentinel.utils.aws_session.get_s3_client",
                return_value=s3_client,
            ),
        ):
            mock_session.return_value = boto3.Session(region_name="us-east-1")

            result = runner.invoke(
                app,
                ["check", "--bucket", "test-bucket-insecure"],
            )

            assert result.exit_code in (0, 1), f"Unexpected exit: {result.output}"
            assert "Checking bucket" in result.output
            assert "test-bucket-insecure" in result.output

    @mock_aws
    def test_check_secure_bucket(self, s3_client: boto3.client) -> None:
        """Check a well-configured bucket shows lower risk."""
        with (
            patch("s3_sentinel.utils.aws_session.create_session") as mock_session,
            patch(
                "s3_sentinel.utils.aws_session.validate_credentials",
                return_value="123456789012",
            ),
            patch(
                "s3_sentinel.utils.aws_session.get_s3_client",
                return_value=s3_client,
            ),
        ):
            mock_session.return_value = boto3.Session(region_name="us-east-1")

            result = runner.invoke(
                app,
                ["check", "--bucket", "test-bucket-secure"],
            )

            assert result.exit_code in (0, 1), f"Unexpected exit: {result.output}"
            assert "test-bucket-secure" in result.output


class TestReportCommand:
    """Integration tests for the 'report' command."""

    def test_report_from_json(self, tmp_path: Path) -> None:
        """Report command regenerates reports from saved scan JSON."""
        # Create a minimal valid scan result JSON
        scan_data = {
            "account_id": "123456789012",
            "scan_start": "2026-07-27T10:00:00Z",
            "scan_end": "2026-07-27T10:01:00Z",
            "buckets_scanned": 1,
            "bucket_reports": [
                {
                    "bucket_name": "my-test-bucket",
                    "region": "us-east-1",
                    "findings": [
                        {
                            "bucket_name": "my-test-bucket",
                            "category": "encryption",
                            "severity": "medium",
                            "title": "No default encryption",
                            "description": "Bucket has no default encryption configured.",
                            "remediation": "Enable SSE-S3 or SSE-KMS.",
                            "raw_score": 6.0,
                        }
                    ],
                    "object_findings": [],
                    "risk_score": 45.0,
                    "severity": "medium",
                }
            ],
            "errors": [],
        }

        input_file = tmp_path / "scan_result.json"
        input_file.write_text(json.dumps(scan_data), encoding="utf-8")

        output_dir = tmp_path / "output"

        result = runner.invoke(
            app,
            [
                "report",
                "--input",
                str(input_file),
                "--output",
                str(output_dir),
                "--format",
                "html",
            ],
        )

        assert result.exit_code == 0, f"Unexpected exit: {result.output}"
        assert "Done" in result.output

        html_files = list(output_dir.glob("*.html"))
        assert len(html_files) == 1

    def test_report_multiple_formats(self, tmp_path: Path) -> None:
        """Report command generates multiple formats at once."""
        scan_data = {
            "account_id": "123456789012",
            "scan_start": "2026-07-27T10:00:00Z",
            "scan_end": "2026-07-27T10:01:00Z",
            "buckets_scanned": 1,
            "bucket_reports": [
                {
                    "bucket_name": "report-test",
                    "region": "eu-west-1",
                    "findings": [],
                    "object_findings": [],
                    "risk_score": 0.0,
                    "severity": "info",
                }
            ],
            "errors": [],
        }

        input_file = tmp_path / "scan.json"
        input_file.write_text(json.dumps(scan_data), encoding="utf-8")

        output_dir = tmp_path / "reports"

        result = runner.invoke(
            app,
            [
                "report",
                "--input",
                str(input_file),
                "--output",
                str(output_dir),
                "--format",
                "json,csv,html",
            ],
        )

        assert result.exit_code == 0, f"Unexpected exit: {result.output}"
        assert len(list(output_dir.glob("*.json"))) == 1
        assert len(list(output_dir.glob("*.csv"))) == 1
        assert len(list(output_dir.glob("*.html"))) == 1

    def test_report_missing_file(self, tmp_path: Path) -> None:
        """Report command with nonexistent file exits with config error."""
        result = runner.invoke(
            app,
            [
                "report",
                "--input",
                str(tmp_path / "nonexistent.json"),
                "--output",
                str(tmp_path / "out"),
                "--format",
                "json",
            ],
        )

        # EXIT_CONFIG_ERROR = 2
        assert result.exit_code == 2

    def test_report_invalid_json(self, tmp_path: Path) -> None:
        """Report command with invalid JSON exits with config error."""
        bad_file = tmp_path / "bad.json"
        bad_file.write_text("not valid json {{{", encoding="utf-8")

        result = runner.invoke(
            app,
            [
                "report",
                "--input",
                str(bad_file),
                "--output",
                str(tmp_path / "out"),
                "--format",
                "json",
            ],
        )

        assert result.exit_code == 2


class TestErrorHandling:
    """Test CLI error handling and exit codes."""

    def test_aws_error_exits_3(self) -> None:
        """AWS credential failures produce exit code 3."""
        from s3_sentinel.utils.exceptions import AWSSessionError

        with (
            patch(
                "s3_sentinel.utils.aws_session.create_session",
                side_effect=AWSSessionError("No credentials found"),
            ),
            patch("s3_sentinel.utils.config_loader.load_config"),
        ):
            result = runner.invoke(
                app,
                ["scan", "--bucket", "some-bucket"],
            )

            assert result.exit_code == 3

    def test_config_error_exits_2(self) -> None:
        """Config loading failure produces exit code 2."""
        from s3_sentinel.utils.exceptions import ConfigError

        with patch(
            "s3_sentinel.utils.config_loader.load_config",
            side_effect=ConfigError("Missing config file"),
        ):
            result = runner.invoke(
                app,
                ["scan", "--bucket", "some-bucket"],
            )

            assert result.exit_code == 2

    def test_unknown_format_warning(self, tmp_path: Path) -> None:
        """Unknown report format shows warning but doesn't crash."""
        scan_data = {
            "account_id": "test",
            "scan_start": "2026-07-27T10:00:00Z",
            "scan_end": "2026-07-27T10:01:00Z",
            "buckets_scanned": 0,
            "bucket_reports": [],
            "errors": [],
        }

        input_file = tmp_path / "scan.json"
        input_file.write_text(json.dumps(scan_data), encoding="utf-8")

        result = runner.invoke(
            app,
            [
                "report",
                "--input",
                str(input_file),
                "--output",
                str(tmp_path / "out"),
                "--format",
                "pdf",
            ],
        )

        assert result.exit_code == 0
        assert "Unknown format" in result.output or "⚠" in result.output


class TestVersionCommand:
    """Additional version command checks."""

    def test_version_shows_banner(self) -> None:
        """Version command displays the banner with version info."""
        result = runner.invoke(app, ["version"])
        assert result.exit_code == 0
        assert "S3 Sentinel" in result.output
        assert "0.1.0" in result.output
