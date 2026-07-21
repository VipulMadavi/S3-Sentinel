"""Tests for LoggingScanner."""

import boto3
import pytest
from moto import mock_aws

from s3_sentinel.models.findings import Severity
from s3_sentinel.scanners.logging_check import LoggingScanner


def _grant_log_delivery(s3_client, target_bucket: str) -> None:
    """Grant log-delivery permissions to the target bucket (required by moto)."""
    # Grant via ACL
    s3_client.put_bucket_acl(
        Bucket=target_bucket,
        AccessControlPolicy={
            "Grants": [
                {
                    "Grantee": {
                        "Type": "Group",
                        "URI": "http://acs.amazonaws.com/groups/s3/LogDelivery",
                    },
                    "Permission": "WRITE",
                },
                {
                    "Grantee": {
                        "Type": "Group",
                        "URI": "http://acs.amazonaws.com/groups/s3/LogDelivery",
                    },
                    "Permission": "READ_ACP",
                },
                {
                    "Grantee": {
                        "Type": "CanonicalUser",
                        "ID": s3_client.get_bucket_acl(Bucket=target_bucket)["Owner"]["ID"],
                    },
                    "Permission": "FULL_CONTROL",
                },
            ],
            "Owner": s3_client.get_bucket_acl(Bucket=target_bucket)["Owner"],
        },
    )


@pytest.fixture
def s3_client():
    """Create a mocked S3 client."""
    with mock_aws():
        client = boto3.client("s3", region_name="us-east-1")
        yield client


@pytest.mark.integration
class TestLoggingScanner:
    """Tests for logging configuration checks."""

    def test_logging_disabled(self, s3_client) -> None:
        """Bucket with no logging should be medium."""
        s3_client.create_bucket(Bucket="no-logging")

        scanner = LoggingScanner(s3_client)
        findings = scanner.scan_bucket("no-logging")

        assert len(findings) == 1
        assert findings[0].severity == Severity.MEDIUM
        assert "disabled" in findings[0].title

    def test_logging_enabled(self, s3_client) -> None:
        """Bucket with logging to separate bucket should be info."""
        s3_client.create_bucket(Bucket="source-bucket")
        s3_client.create_bucket(Bucket="log-bucket")
        _grant_log_delivery(s3_client, "log-bucket")

        s3_client.put_bucket_logging(
            Bucket="source-bucket",
            BucketLoggingStatus={
                "LoggingEnabled": {
                    "TargetBucket": "log-bucket",
                    "TargetPrefix": "logs/",
                }
            },
        )

        scanner = LoggingScanner(s3_client)
        findings = scanner.scan_bucket("source-bucket")

        assert len(findings) == 1
        assert findings[0].severity == Severity.INFO
        assert "enabled" in findings[0].title

    def test_circular_logging(self, s3_client) -> None:
        """Bucket logging to itself should be medium."""
        s3_client.create_bucket(Bucket="self-log-bucket")
        _grant_log_delivery(s3_client, "self-log-bucket")

        s3_client.put_bucket_logging(
            Bucket="self-log-bucket",
            BucketLoggingStatus={
                "LoggingEnabled": {
                    "TargetBucket": "self-log-bucket",
                    "TargetPrefix": "logs/",
                }
            },
        )

        scanner = LoggingScanner(s3_client)
        findings = scanner.scan_bucket("self-log-bucket")

        assert len(findings) == 1
        assert findings[0].severity == Severity.MEDIUM
        assert "Circular" in findings[0].title
