"""Tests for LifecycleScanner."""

import boto3
import pytest
from moto import mock_aws

from s3_sentinel.models.findings import Severity
from s3_sentinel.scanners.lifecycle import LifecycleScanner


@pytest.fixture
def s3_client():
    """Create a mocked S3 client."""
    with mock_aws():
        client = boto3.client("s3", region_name="us-east-1")
        yield client


@pytest.mark.integration
class TestLifecycleScanner:
    """Tests for lifecycle configuration checks."""

    def test_no_lifecycle(self, s3_client) -> None:
        """Bucket with no lifecycle should be low."""
        s3_client.create_bucket(Bucket="no-lifecycle")

        scanner = LifecycleScanner(s3_client)
        findings = scanner.scan_bucket("no-lifecycle")

        assert len(findings) == 1
        assert findings[0].severity == Severity.LOW
        assert "No lifecycle" in findings[0].title

    def test_lifecycle_with_multipart_cleanup(self, s3_client) -> None:
        """Bucket with proper lifecycle should be info."""
        s3_client.create_bucket(Bucket="good-lifecycle")
        s3_client.put_bucket_lifecycle_configuration(
            Bucket="good-lifecycle",
            LifecycleConfiguration={
                "Rules": [
                    {
                        "ID": "cleanup-multipart",
                        "Status": "Enabled",
                        "Filter": {"Prefix": ""},
                        "AbortIncompleteMultipartUpload": {"DaysAfterInitiation": 7},
                    },
                    {
                        "ID": "transition-to-ia",
                        "Status": "Enabled",
                        "Filter": {"Prefix": ""},
                        "Transitions": [{"Days": 90, "StorageClass": "STANDARD_IA"}],
                    },
                ]
            },
        )

        scanner = LifecycleScanner(s3_client)
        findings = scanner.scan_bucket("good-lifecycle")

        assert len(findings) == 1
        assert findings[0].severity == Severity.INFO

    def test_aggressive_deletion(self, s3_client) -> None:
        """Lifecycle with short expiration should be flagged."""
        s3_client.create_bucket(Bucket="aggressive")
        s3_client.put_bucket_lifecycle_configuration(
            Bucket="aggressive",
            LifecycleConfiguration={
                "Rules": [
                    {
                        "ID": "delete-fast",
                        "Status": "Enabled",
                        "Filter": {"Prefix": ""},
                        "Expiration": {"Days": 7},
                        "AbortIncompleteMultipartUpload": {"DaysAfterInitiation": 1},
                    }
                ]
            },
        )

        scanner = LifecycleScanner(s3_client)
        findings = scanner.scan_bucket("aggressive")

        # Should flag aggressive deletion
        aggressive_findings = [
            f for f in findings if "Aggressive" in f.title or "7 days" in f.title
        ]
        assert len(aggressive_findings) == 1
        assert aggressive_findings[0].severity == Severity.LOW

    def test_no_multipart_cleanup(self, s3_client) -> None:
        """Lifecycle without multipart cleanup should be flagged."""
        s3_client.create_bucket(Bucket="no-multipart")
        s3_client.put_bucket_lifecycle_configuration(
            Bucket="no-multipart",
            LifecycleConfiguration={
                "Rules": [
                    {
                        "ID": "transition-only",
                        "Status": "Enabled",
                        "Filter": {"Prefix": ""},
                        "Transitions": [{"Days": 90, "StorageClass": "GLACIER"}],
                    }
                ]
            },
        )

        scanner = LifecycleScanner(s3_client)
        findings = scanner.scan_bucket("no-multipart")

        multipart_findings = [f for f in findings if "multipart" in f.title.lower()]
        assert len(multipart_findings) == 1
        assert multipart_findings[0].severity == Severity.LOW
