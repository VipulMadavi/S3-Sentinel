"""Tests for ACLScanner."""

import boto3
import pytest
from moto import mock_aws

from s3_sentinel.models.findings import Severity
from s3_sentinel.scanners.acl import ACLScanner


@pytest.fixture
def s3_client():
    """Create a mocked S3 client."""
    with mock_aws():
        client = boto3.client("s3", region_name="us-east-1")
        yield client


@pytest.mark.integration
class TestACLScanner:
    """Tests for bucket ACL analysis."""

    def test_private_acl(self, s3_client) -> None:
        """Private bucket should return no findings."""
        s3_client.create_bucket(Bucket="private-bucket")

        scanner = ACLScanner(s3_client)
        findings = scanner.scan_bucket("private-bucket")

        # Owner-only grants are normal, should produce no findings
        assert len(findings) == 0

    def test_public_read_acl(self, s3_client) -> None:
        """Bucket with public-read ACL should be high severity."""
        s3_client.create_bucket(Bucket="public-read-bucket")
        s3_client.put_bucket_acl(Bucket="public-read-bucket", ACL="public-read")

        scanner = ACLScanner(s3_client)
        findings = scanner.scan_bucket("public-read-bucket")

        assert len(findings) >= 1
        severities = [f.severity for f in findings]
        assert Severity.HIGH in severities

    def test_public_read_write_acl(self, s3_client) -> None:
        """Bucket with public-read-write ACL should be critical or high."""
        s3_client.create_bucket(Bucket="public-rw-bucket")
        s3_client.put_bucket_acl(Bucket="public-rw-bucket", ACL="public-read-write")

        scanner = ACLScanner(s3_client)
        findings = scanner.scan_bucket("public-rw-bucket")

        assert len(findings) >= 1
        severities = [f.severity for f in findings]
        # public-read-write grants both READ and WRITE to AllUsers
        assert Severity.CRITICAL in severities or Severity.HIGH in severities

    def test_authenticated_read_acl(self, s3_client) -> None:
        """Bucket with authenticated-read ACL should be medium."""
        s3_client.create_bucket(Bucket="auth-read-bucket")
        s3_client.put_bucket_acl(Bucket="auth-read-bucket", ACL="authenticated-read")

        scanner = ACLScanner(s3_client)
        findings = scanner.scan_bucket("auth-read-bucket")

        assert len(findings) >= 1
        severities = [f.severity for f in findings]
        assert Severity.MEDIUM in severities
