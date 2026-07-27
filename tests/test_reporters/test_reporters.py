"""Tests for report generators."""

from __future__ import annotations

import csv
import io
import json
from typing import TYPE_CHECKING

import pytest

if TYPE_CHECKING:
    from pathlib import Path

from s3_sentinel.models.findings import (
    CheckCategory,
    Finding,
    Severity,
)
from s3_sentinel.models.report import BucketReport, ScanResult
from s3_sentinel.reporters.csv_report import CSVReporter
from s3_sentinel.reporters.html_report import HTMLReporter
from s3_sentinel.reporters.json_report import JSONReporter


@pytest.fixture
def sample_result() -> ScanResult:
    """A minimal scan result with findings for testing."""
    result = ScanResult(
        account_id="123456789012",
        bucket_reports=[
            BucketReport(
                bucket_name="test-bucket",
                region="us-east-1",
                risk_score=72.0,
                severity=Severity.HIGH,
                findings=[
                    Finding(
                        bucket_name="test-bucket",
                        category=CheckCategory.PUBLIC_ACCESS,
                        severity=Severity.CRITICAL,
                        title="Public access enabled",
                        description="Block Public Access is disabled",
                        remediation="Enable Block Public Access",
                        raw_score=10.0,
                    ),
                    Finding(
                        bucket_name="test-bucket",
                        category=CheckCategory.ENCRYPTION,
                        severity=Severity.HIGH,
                        title="No encryption",
                        description="Default encryption not configured",
                        remediation="Enable SSE-KMS",
                        raw_score=7.0,
                    ),
                ],
            ),
            BucketReport(
                bucket_name="clean-bucket",
                region="eu-west-1",
                risk_score=0.0,
                severity=Severity.INFO,
            ),
        ],
    )
    result.finalize()
    return result


@pytest.fixture
def empty_result() -> ScanResult:
    """An empty scan result."""
    result = ScanResult(account_id="000000000000")
    result.finalize()
    return result


class TestJSONReporter:
    """Test JSON report generation."""

    def test_format_name(self) -> None:
        reporter = JSONReporter()
        assert reporter.format_name == "json"
        assert reporter.file_extension == ".json"

    def test_generate_valid_json(self, sample_result: ScanResult) -> None:
        reporter = JSONReporter()
        output = reporter.generate(sample_result)
        data = json.loads(output)

        assert data["account_id"] == "123456789012"
        assert len(data["bucket_reports"]) == 2
        assert data["bucket_reports"][0]["bucket_name"] == "test-bucket"
        assert data["bucket_reports"][0]["risk_score"] == 72.0

    def test_generate_empty_result(self, empty_result: ScanResult) -> None:
        reporter = JSONReporter()
        output = reporter.generate(empty_result)
        data = json.loads(output)

        assert data["bucket_reports"] == []
        assert data["buckets_scanned"] == 0

    def test_write_creates_file(
        self, sample_result: ScanResult, tmp_path: Path
    ) -> None:
        reporter = JSONReporter()
        out_file = tmp_path / "reports" / "scan.json"
        result_path = reporter.write(sample_result, out_file)

        assert result_path == out_file
        assert out_file.exists()
        data = json.loads(out_file.read_text(encoding="utf-8"))
        assert data["account_id"] == "123456789012"


class TestCSVReporter:
    """Test CSV report generation."""

    def test_format_name(self) -> None:
        reporter = CSVReporter()
        assert reporter.format_name == "csv"
        assert reporter.file_extension == ".csv"

    def test_generate_has_header_and_rows(self, sample_result: ScanResult) -> None:
        reporter = CSVReporter()
        output = reporter.generate(sample_result)

        reader = csv.DictReader(io.StringIO(output))
        rows = list(reader)

        # 2 findings in test-bucket, 0 in clean-bucket
        assert len(rows) == 2
        assert rows[0]["bucket_name"] == "test-bucket"
        assert rows[0]["category"] == "public_access"
        assert rows[0]["severity"] == "critical"
        assert rows[0]["title"] == "Public access enabled"
        assert rows[0]["risk_score"] == "72.0"

    def test_generate_empty_result(self, empty_result: ScanResult) -> None:
        reporter = CSVReporter()
        output = reporter.generate(empty_result)

        reader = csv.DictReader(io.StringIO(output))
        rows = list(reader)
        assert len(rows) == 0

    def test_write_creates_file(
        self, sample_result: ScanResult, tmp_path: Path
    ) -> None:
        reporter = CSVReporter()
        out_file = tmp_path / "scan.csv"
        reporter.write(sample_result, out_file)

        assert out_file.exists()
        content = out_file.read_text(encoding="utf-8")
        assert "bucket_name" in content
        assert "test-bucket" in content


class TestHTMLReporter:
    """Test HTML report generation."""

    def test_format_name(self) -> None:
        reporter = HTMLReporter()
        assert reporter.format_name == "html"
        assert reporter.file_extension == ".html"

    def test_generate_contains_key_elements(
        self, sample_result: ScanResult
    ) -> None:
        reporter = HTMLReporter()
        output = reporter.generate(sample_result)

        assert "<!DOCTYPE html>" in output
        assert "S3 Sentinel" in output
        assert "test-bucket" in output
        assert "clean-bucket" in output
        assert "123456789012" in output
        assert "Public access enabled" in output

    def test_generate_contains_severity_badges(
        self, sample_result: ScanResult
    ) -> None:
        reporter = HTMLReporter()
        output = reporter.generate(sample_result)

        # Should have severity colors
        assert "#dc2626" in output  # critical red
        assert "CRITICAL" in output

    def test_generate_empty_result(self, empty_result: ScanResult) -> None:
        reporter = HTMLReporter()
        output = reporter.generate(empty_result)

        assert "<!DOCTYPE html>" in output
        assert "S3 Sentinel" in output

    def test_write_creates_file(
        self, sample_result: ScanResult, tmp_path: Path
    ) -> None:
        reporter = HTMLReporter()
        out_file = tmp_path / "report.html"
        reporter.write(sample_result, out_file)

        assert out_file.exists()
        content = out_file.read_text(encoding="utf-8")
        assert "test-bucket" in content
