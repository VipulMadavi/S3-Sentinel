"""Tests for EncryptionScanner."""

import json

import boto3
import pytest
from moto import mock_aws

from s3_sentinel.models.findings import Severity
from s3_sentinel.scanners.encryption import EncryptionScanner


@pytest.fixture
def s3_client():
    """Create a mocked S3 client."""
    with mock_aws():
        client = boto3.client("s3", region_name="us-east-1")
        yield client


@pytest.mark.integration
class TestEncryptionScanner:
    """Tests for encryption checks."""

    def test_sse_s3_encryption(self, s3_client) -> None:
        """SSE-S3 encryption should produce a low finding."""
        s3_client.create_bucket(Bucket="sse-s3-bucket")
        s3_client.put_bucket_encryption(
            Bucket="sse-s3-bucket",
            ServerSideEncryptionConfiguration={
                "Rules": [
                    {
                        "ApplyServerSideEncryptionByDefault": {
                            "SSEAlgorithm": "AES256",
                        }
                    }
                ]
            },
        )

        scanner = EncryptionScanner(s3_client)
        findings = scanner.scan_bucket("sse-s3-bucket")

        # Should find SSE-S3 info + secure transport finding
        encryption_findings = [f for f in findings if "AES256" in f.title or "SSE-S3" in f.title]
        assert len(encryption_findings) == 1
        assert encryption_findings[0].severity == Severity.LOW

    def test_sse_kms_encryption(self, s3_client) -> None:
        """SSE-KMS encryption should produce an info finding."""
        s3_client.create_bucket(Bucket="sse-kms-bucket")
        s3_client.put_bucket_encryption(
            Bucket="sse-kms-bucket",
            ServerSideEncryptionConfiguration={
                "Rules": [
                    {
                        "ApplyServerSideEncryptionByDefault": {
                            "SSEAlgorithm": "aws:kms",
                            "KMSMasterKeyID": "arn:aws:kms:us-east-1:123456789012:key/test-key",
                        }
                    }
                ]
            },
        )

        scanner = EncryptionScanner(s3_client)
        findings = scanner.scan_bucket("sse-kms-bucket")

        encryption_findings = [f for f in findings if "KMS" in f.title]
        assert len(encryption_findings) == 1
        assert encryption_findings[0].severity == Severity.INFO

    def test_secure_transport_detected(self, s3_client) -> None:
        """Bucket with SecureTransport policy should be info."""
        s3_client.create_bucket(Bucket="https-bucket")
        s3_client.put_bucket_encryption(
            Bucket="https-bucket",
            ServerSideEncryptionConfiguration={
                "Rules": [{"ApplyServerSideEncryptionByDefault": {"SSEAlgorithm": "AES256"}}]
            },
        )
        policy = {
            "Version": "2012-10-17",
            "Statement": [
                {
                    "Effect": "Deny",
                    "Principal": "*",
                    "Action": "s3:*",
                    "Resource": "arn:aws:s3:::https-bucket/*",
                    "Condition": {"Bool": {"aws:SecureTransport": "false"}},
                }
            ],
        }
        s3_client.put_bucket_policy(Bucket="https-bucket", Policy=json.dumps(policy))

        scanner = EncryptionScanner(s3_client)
        findings = scanner.scan_bucket("https-bucket")

        transport_findings = [f for f in findings if "HTTPS" in f.title]
        assert len(transport_findings) == 1
        assert transport_findings[0].severity == Severity.INFO

    def test_no_secure_transport(self, s3_client) -> None:
        """Bucket without SecureTransport should be medium."""
        s3_client.create_bucket(Bucket="http-bucket")
        s3_client.put_bucket_encryption(
            Bucket="http-bucket",
            ServerSideEncryptionConfiguration={
                "Rules": [{"ApplyServerSideEncryptionByDefault": {"SSEAlgorithm": "AES256"}}]
            },
        )

        scanner = EncryptionScanner(s3_client)
        findings = scanner.scan_bucket("http-bucket")

        transport_findings = [
            f for f in findings if "HTTPS" in f.title or "SecureTransport" in f.title
        ]
        assert len(transport_findings) == 1
        assert transport_findings[0].severity == Severity.MEDIUM
