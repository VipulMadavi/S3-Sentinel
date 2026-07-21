"""Tests for report models."""

from s3_sentinel.models.findings import CheckCategory, Finding, Severity
from s3_sentinel.models.report import BucketReport, ScanResult


class TestBucketReport:
    """Tests for BucketReport model."""

    def test_empty_report(self) -> None:
        r = BucketReport(bucket_name="empty-bucket")
        assert r.total_findings == 0
        assert r.critical_count == 0
        assert r.severity == Severity.INFO

    def test_report_with_findings(self) -> None:
        findings = [
            Finding(
                bucket_name="test",
                category=CheckCategory.PUBLIC_ACCESS,
                severity=Severity.CRITICAL,
                title="Public",
                description="Publicly accessible.",
            ),
            Finding(
                bucket_name="test",
                category=CheckCategory.ENCRYPTION,
                severity=Severity.HIGH,
                title="No encryption",
                description="No encryption.",
            ),
        ]
        r = BucketReport(
            bucket_name="test",
            findings=findings,
            risk_score=85.0,
            severity=Severity.CRITICAL,
        )
        assert r.total_findings == 2
        assert r.critical_count == 1
        assert r.risk_score == 85.0


class TestScanResult:
    """Tests for ScanResult model."""

    def test_empty_scan(self) -> None:
        result = ScanResult(account_id="123456789012")
        assert result.total_findings == 0
        assert result.highest_severity == Severity.INFO
        assert result.scan_end is None

    def test_finalize(self) -> None:
        result = ScanResult(account_id="123456789012")
        result.bucket_reports = [
            BucketReport(bucket_name="b1"),
            BucketReport(bucket_name="b2"),
        ]
        result.finalize()
        assert result.scan_end is not None
        assert result.buckets_scanned == 2

    def test_highest_severity(self) -> None:
        result = ScanResult(
            account_id="123456789012",
            bucket_reports=[
                BucketReport(bucket_name="low", severity=Severity.LOW),
                BucketReport(bucket_name="high", severity=Severity.HIGH),
            ],
        )
        assert result.highest_severity == Severity.HIGH

    def test_serialization(self) -> None:
        result = ScanResult(account_id="123456789012")
        data = result.model_dump()
        assert data["account_id"] == "123456789012"
        assert "bucket_reports" in data
        assert "total_findings" in data
