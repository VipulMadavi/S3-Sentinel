"""Tests for PublicAccessScanner."""

import boto3
import pytest
from moto import mock_aws

from s3_sentinel.models.findings import Severity
from s3_sentinel.scanners.public_access import PublicAccessScanner


@pytest.fixture
def s3_client():
    """Create a mocked S3 client."""
    with mock_aws():
        client = boto3.client("s3", region_name="us-east-1")
        yield client


@pytest.mark.integration
class TestPublicAccessScanner:
    """Tests for public access block checks."""

    def test_no_public_access_block(self, s3_client) -> None:
        """Bucket with no BPA config should be critical."""
        s3_client.create_bucket(Bucket="no-bpa-bucket")
        # Moto creates buckets without BPA by default

        scanner = PublicAccessScanner(s3_client)
        findings = scanner.scan_bucket("no-bpa-bucket")

        assert len(findings) == 1
        assert findings[0].severity == Severity.CRITICAL
        assert "not configured" in findings[0].title

    def test_all_bpa_enabled(self, s3_client) -> None:
        """Bucket with all BPA settings should be info."""
        s3_client.create_bucket(Bucket="secure-bucket")
        s3_client.put_public_access_block(
            Bucket="secure-bucket",
            PublicAccessBlockConfiguration={
                "BlockPublicAcls": True,
                "IgnorePublicAcls": True,
                "BlockPublicPolicy": True,
                "RestrictPublicBuckets": True,
            },
        )

        scanner = PublicAccessScanner(s3_client)
        findings = scanner.scan_bucket("secure-bucket")

        assert len(findings) == 1
        assert findings[0].severity == Severity.INFO
        assert "fully enabled" in findings[0].title

    def test_partial_bpa(self, s3_client) -> None:
        """Bucket with some BPA disabled should be high."""
        s3_client.create_bucket(Bucket="partial-bucket")
        s3_client.put_public_access_block(
            Bucket="partial-bucket",
            PublicAccessBlockConfiguration={
                "BlockPublicAcls": True,
                "IgnorePublicAcls": True,
                "BlockPublicPolicy": False,
                "RestrictPublicBuckets": False,
            },
        )

        scanner = PublicAccessScanner(s3_client)
        findings = scanner.scan_bucket("partial-bucket")

        assert len(findings) == 1
        assert findings[0].severity == Severity.HIGH
        assert "partially disabled" in findings[0].title

    def test_all_bpa_disabled(self, s3_client) -> None:
        """Bucket with all BPA disabled should be critical."""
        s3_client.create_bucket(Bucket="open-bucket")
        s3_client.put_public_access_block(
            Bucket="open-bucket",
            PublicAccessBlockConfiguration={
                "BlockPublicAcls": False,
                "IgnorePublicAcls": False,
                "BlockPublicPolicy": False,
                "RestrictPublicBuckets": False,
            },
        )

        scanner = PublicAccessScanner(s3_client)
        findings = scanner.scan_bucket("open-bucket")

        assert len(findings) == 1
        assert findings[0].severity == Severity.CRITICAL
        assert "All Block Public Access" in findings[0].title
