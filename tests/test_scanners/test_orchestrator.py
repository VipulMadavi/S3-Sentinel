"""Tests for the ScanOrchestrator."""

import json

import boto3
import pytest
from moto import mock_aws

from s3_sentinel.models.findings import Severity
from s3_sentinel.scanners.orchestrator import ScanOrchestrator
from s3_sentinel.utils.config_loader import AppConfig


@pytest.fixture
def s3_client():
    """Create a mocked S3 client."""
    with mock_aws():
        client = boto3.client("s3", region_name="us-east-1")
        yield client


@pytest.fixture
def config():
    """Default app config."""
    return AppConfig()


@pytest.mark.integration
class TestScanOrchestrator:
    """Tests for the scan orchestrator."""

    def test_discover_buckets(self, s3_client, config) -> None:
        """Should list all buckets in the account."""
        s3_client.create_bucket(Bucket="bucket-a")
        s3_client.create_bucket(Bucket="bucket-b")

        orchestrator = ScanOrchestrator(s3_client, config)
        buckets = orchestrator.discover_buckets()

        assert "bucket-a" in buckets
        assert "bucket-b" in buckets

    def test_scan_single_bucket(self, s3_client, config) -> None:
        """Should scan a specific bucket and return findings."""
        s3_client.create_bucket(Bucket="target-bucket")

        orchestrator = ScanOrchestrator(s3_client, config)
        report = orchestrator.scan_bucket("target-bucket")

        assert report.bucket_name == "target-bucket"
        assert report.total_findings > 0

    def test_run_all_buckets(self, s3_client, config) -> None:
        """Should scan all discovered buckets."""
        s3_client.create_bucket(Bucket="bucket-one")
        s3_client.create_bucket(Bucket="bucket-two")

        orchestrator = ScanOrchestrator(s3_client, config)
        result = orchestrator.run(account_id="123456789012")

        assert result.account_id == "123456789012"
        assert result.buckets_scanned == 2
        assert result.scan_end is not None
        assert result.total_findings > 0

    def test_run_specific_bucket(self, s3_client, config) -> None:
        """Should scan only the specified bucket."""
        s3_client.create_bucket(Bucket="only-this")
        s3_client.create_bucket(Bucket="not-this")

        orchestrator = ScanOrchestrator(s3_client, config)
        result = orchestrator.run(bucket="only-this", account_id="123456789012")

        assert result.buckets_scanned == 1
        assert result.bucket_reports[0].bucket_name == "only-this"

    def test_secure_bucket_has_info_findings(self, s3_client, config) -> None:
        """A well-configured bucket should only have info/low findings."""
        s3_client.create_bucket(Bucket="secure")
        s3_client.put_public_access_block(
            Bucket="secure",
            PublicAccessBlockConfiguration={
                "BlockPublicAcls": True,
                "IgnorePublicAcls": True,
                "BlockPublicPolicy": True,
                "RestrictPublicBuckets": True,
            },
        )
        s3_client.put_bucket_encryption(
            Bucket="secure",
            ServerSideEncryptionConfiguration={
                "Rules": [
                    {
                        "ApplyServerSideEncryptionByDefault": {
                            "SSEAlgorithm": "aws:kms",
                            "KMSMasterKeyID": "arn:aws:kms:us-east-1:123:key/test",
                        }
                    }
                ]
            },
        )
        s3_client.put_bucket_versioning(
            Bucket="secure",
            VersioningConfiguration={"Status": "Enabled"},
        )

        orchestrator = ScanOrchestrator(s3_client, config)
        report = orchestrator.scan_bucket("secure")

        # Should not have any critical findings
        critical = [f for f in report.findings if f.severity == Severity.CRITICAL]
        assert len(critical) == 0

    def test_insecure_bucket_has_critical_findings(self, s3_client, config) -> None:
        """A misconfigured bucket should have critical findings."""
        s3_client.create_bucket(Bucket="insecure")
        policy = {
            "Version": "2012-10-17",
            "Statement": [
                {
                    "Effect": "Allow",
                    "Principal": "*",
                    "Action": "s3:*",
                    "Resource": "arn:aws:s3:::insecure/*",
                }
            ],
        }
        s3_client.put_bucket_policy(Bucket="insecure", Policy=json.dumps(policy))

        orchestrator = ScanOrchestrator(s3_client, config)
        report = orchestrator.scan_bucket("insecure")

        assert report.severity == Severity.CRITICAL
        critical = [f for f in report.findings if f.severity == Severity.CRITICAL]
        assert len(critical) >= 1
