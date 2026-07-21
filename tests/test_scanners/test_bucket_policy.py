"""Tests for BucketPolicyScanner."""

import json

import boto3
import pytest
from moto import mock_aws

from s3_sentinel.models.findings import Severity
from s3_sentinel.scanners.bucket_policy import BucketPolicyScanner


@pytest.fixture
def s3_client():
    """Create a mocked S3 client."""
    with mock_aws():
        client = boto3.client("s3", region_name="us-east-1")
        yield client


@pytest.mark.integration
class TestBucketPolicyScanner:
    """Tests for bucket policy analysis."""

    def test_no_policy(self, s3_client) -> None:
        """Bucket with no policy should return no findings."""
        s3_client.create_bucket(Bucket="no-policy")

        scanner = BucketPolicyScanner(s3_client)
        findings = scanner.scan_bucket("no-policy")

        assert len(findings) == 0

    def test_wildcard_principal_full_access(self, s3_client) -> None:
        """Wildcard principal with s3:* should be critical."""
        s3_client.create_bucket(Bucket="full-access")
        policy = {
            "Version": "2012-10-17",
            "Statement": [
                {
                    "Effect": "Allow",
                    "Principal": "*",
                    "Action": "s3:*",
                    "Resource": "arn:aws:s3:::full-access/*",
                }
            ],
        }
        s3_client.put_bucket_policy(Bucket="full-access", Policy=json.dumps(policy))

        scanner = BucketPolicyScanner(s3_client)
        findings = scanner.scan_bucket("full-access")

        assert len(findings) == 1
        assert findings[0].severity == Severity.CRITICAL
        assert "full S3 access" in findings[0].title

    def test_wildcard_principal_read_access(self, s3_client) -> None:
        """Wildcard principal with GetObject should be high."""
        s3_client.create_bucket(Bucket="read-access")
        policy = {
            "Version": "2012-10-17",
            "Statement": [
                {
                    "Effect": "Allow",
                    "Principal": "*",
                    "Action": "s3:GetObject",
                    "Resource": "arn:aws:s3:::read-access/*",
                }
            ],
        }
        s3_client.put_bucket_policy(Bucket="read-access", Policy=json.dumps(policy))

        scanner = BucketPolicyScanner(s3_client)
        findings = scanner.scan_bucket("read-access")

        assert len(findings) == 1
        assert findings[0].severity == Severity.HIGH

    def test_wildcard_with_conditions(self, s3_client) -> None:
        """Wildcard principal with conditions should be low."""
        s3_client.create_bucket(Bucket="conditioned")
        policy = {
            "Version": "2012-10-17",
            "Statement": [
                {
                    "Effect": "Allow",
                    "Principal": "*",
                    "Action": "s3:GetObject",
                    "Resource": "arn:aws:s3:::conditioned/*",
                    "Condition": {"IpAddress": {"aws:SourceIp": "192.168.1.0/24"}},
                }
            ],
        }
        s3_client.put_bucket_policy(Bucket="conditioned", Policy=json.dumps(policy))

        scanner = BucketPolicyScanner(s3_client)
        findings = scanner.scan_bucket("conditioned")

        assert len(findings) == 1
        assert findings[0].severity == Severity.LOW

    def test_deny_statement_ignored(self, s3_client) -> None:
        """Deny statements should not generate findings."""
        s3_client.create_bucket(Bucket="deny-only")
        policy = {
            "Version": "2012-10-17",
            "Statement": [
                {
                    "Effect": "Deny",
                    "Principal": "*",
                    "Action": "s3:*",
                    "Resource": "arn:aws:s3:::deny-only/*",
                    "Condition": {"Bool": {"aws:SecureTransport": "false"}},
                }
            ],
        }
        s3_client.put_bucket_policy(Bucket="deny-only", Policy=json.dumps(policy))

        scanner = BucketPolicyScanner(s3_client)
        findings = scanner.scan_bucket("deny-only")

        assert len(findings) == 0

    def test_aws_dict_wildcard_principal(self, s3_client) -> None:
        """Wildcard in dict format {\"AWS\": \"*\"} should be detected."""
        s3_client.create_bucket(Bucket="dict-principal")
        policy = {
            "Version": "2012-10-17",
            "Statement": [
                {
                    "Effect": "Allow",
                    "Principal": {"AWS": "*"},
                    "Action": "s3:GetObject",
                    "Resource": "arn:aws:s3:::dict-principal/*",
                }
            ],
        }
        s3_client.put_bucket_policy(Bucket="dict-principal", Policy=json.dumps(policy))

        scanner = BucketPolicyScanner(s3_client)
        findings = scanner.scan_bucket("dict-principal")

        assert len(findings) == 1
        assert findings[0].severity == Severity.HIGH
