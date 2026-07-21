"""Tests for VersioningScanner."""

import boto3
import pytest
from moto import mock_aws

from s3_sentinel.models.findings import Severity
from s3_sentinel.scanners.versioning import VersioningScanner


@pytest.fixture
def s3_client():
    """Create a mocked S3 client."""
    with mock_aws():
        client = boto3.client("s3", region_name="us-east-1")
        yield client


@pytest.mark.integration
class TestVersioningScanner:
    """Tests for versioning checks."""

    def test_versioning_not_enabled(self, s3_client) -> None:
        """Bucket with no versioning should be low."""
        s3_client.create_bucket(Bucket="no-version")

        scanner = VersioningScanner(s3_client)
        findings = scanner.scan_bucket("no-version")

        assert len(findings) == 1
        assert findings[0].severity == Severity.LOW
        assert "not enabled" in findings[0].title

    def test_versioning_enabled(self, s3_client) -> None:
        """Bucket with versioning enabled should be low (no MFA Delete)."""
        s3_client.create_bucket(Bucket="versioned")
        s3_client.put_bucket_versioning(
            Bucket="versioned",
            VersioningConfiguration={"Status": "Enabled"},
        )

        scanner = VersioningScanner(s3_client)
        findings = scanner.scan_bucket("versioned")

        assert len(findings) == 1
        assert findings[0].severity == Severity.LOW
        assert "MFA Delete" in findings[0].title

    def test_versioning_suspended(self, s3_client) -> None:
        """Bucket with suspended versioning should be high."""
        s3_client.create_bucket(Bucket="suspended")
        s3_client.put_bucket_versioning(
            Bucket="suspended",
            VersioningConfiguration={"Status": "Enabled"},
        )
        s3_client.put_bucket_versioning(
            Bucket="suspended",
            VersioningConfiguration={"Status": "Suspended"},
        )

        scanner = VersioningScanner(s3_client)
        findings = scanner.scan_bucket("suspended")

        assert len(findings) == 1
        assert findings[0].severity == Severity.HIGH
        assert "suspended" in findings[0].title.lower()
