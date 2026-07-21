"""Scan orchestrator — coordinates all scanners across buckets."""

from __future__ import annotations

import logging
from typing import TYPE_CHECKING

from botocore.exceptions import ClientError

from s3_sentinel.models.findings import Finding, Severity
from s3_sentinel.models.report import BucketReport, ScanResult
from s3_sentinel.scanners.acl import ACLScanner
from s3_sentinel.scanners.bucket_policy import BucketPolicyScanner
from s3_sentinel.scanners.encryption import EncryptionScanner
from s3_sentinel.scanners.lifecycle import LifecycleScanner
from s3_sentinel.scanners.logging_check import LoggingScanner
from s3_sentinel.scanners.objects import ObjectScanner
from s3_sentinel.scanners.public_access import PublicAccessScanner
from s3_sentinel.scanners.versioning import VersioningScanner
from s3_sentinel.utils.exceptions import ScannerError

if TYPE_CHECKING:
    from mypy_boto3_s3 import S3Client

    from s3_sentinel.scanners.base import BaseScanner
    from s3_sentinel.utils.config_loader import AppConfig

logger = logging.getLogger("s3_sentinel.orchestrator")


class ScanOrchestrator:
    """Coordinates scanner execution across one or more buckets.

    Responsibilities:
    - Discover buckets (or accept a specific bucket)
    - Run each scanner against each bucket
    - Collect findings into BucketReports
    - Assemble the final ScanResult
    """

    def __init__(self, client: S3Client, config: AppConfig) -> None:
        self.client = client
        self.config = config
        self._scanners: list[BaseScanner] = self._build_scanners()

    def _build_scanners(self) -> list[BaseScanner]:
        """Instantiate all scanner modules."""
        return [
            PublicAccessScanner(self.client),
            BucketPolicyScanner(self.client),
            ACLScanner(self.client),
            EncryptionScanner(self.client),
            VersioningScanner(self.client),
            LoggingScanner(self.client),
            LifecycleScanner(self.client),
            ObjectScanner(
                self.client,
                max_objects=self.config.scanner.max_objects_per_bucket,
                sensitive_extensions=self.config.sensitivity.sensitive_extensions or None,
                sensitive_patterns=self.config.sensitivity.sensitive_patterns or None,
            ),
        ]

    def discover_buckets(self) -> list[str]:
        """List all S3 buckets in the account.

        Returns:
            List of bucket names.

        Raises:
            ScannerError: If bucket listing fails.
        """
        try:
            response = self.client.list_buckets()
            buckets: list[str] = [b["Name"] for b in response.get("Buckets", []) if "Name" in b]
            logger.info("Discovered %d bucket(s)", len(buckets))
            return buckets
        except ClientError as e:
            msg = f"Failed to list buckets: {e}"
            raise ScannerError("orchestrator", msg) from e

    def scan_bucket(self, bucket_name: str) -> BucketReport:
        """Run all scanners against a single bucket.

        Args:
            bucket_name: Name of the bucket to scan.

        Returns:
            BucketReport with all findings.
        """
        logger.info("Scanning bucket: %s", bucket_name)
        all_findings: list[Finding] = []

        region = self._get_bucket_region(bucket_name)

        for scanner in self._scanners:
            try:
                findings = scanner.scan_bucket(bucket_name)
                all_findings.extend(findings)
                logger.debug("  [%s] → %d finding(s)", scanner.name, len(findings))
            except Exception as e:
                logger.error(
                    "Scanner '%s' failed on bucket '%s': %s",
                    scanner.name,
                    bucket_name,
                    e,
                )

        # Determine overall severity for this bucket
        severity = self._determine_severity(all_findings)

        return BucketReport(
            bucket_name=bucket_name,
            region=region,
            findings=all_findings,
            severity=severity,
        )

    def run(self, bucket: str | None = None, account_id: str = "") -> ScanResult:
        """Execute the full scan pipeline.

        Args:
            bucket: Optional specific bucket to scan. If None, scans all.
            account_id: AWS account ID for the report.

        Returns:
            Complete ScanResult.
        """
        result = ScanResult(account_id=account_id)

        buckets = [bucket] if bucket else self.discover_buckets()

        for bucket_name in buckets:
            try:
                report = self.scan_bucket(bucket_name)
                result.bucket_reports.append(report)
            except Exception as e:
                error_msg = f"Failed to scan bucket '{bucket_name}': {e}"
                logger.error(error_msg)
                result.errors.append(error_msg)

        result.finalize()
        logger.info(
            "Scan complete: %d buckets, %d findings",
            result.buckets_scanned,
            result.total_findings,
        )
        return result

    def _get_bucket_region(self, bucket_name: str) -> str:
        """Get the region of a bucket."""
        try:
            response = self.client.get_bucket_location(Bucket=bucket_name)
            location = response.get("LocationConstraint")
            # None means us-east-1
            return location or "us-east-1"
        except ClientError:
            return "unknown"

    @staticmethod
    def _determine_severity(findings: list[Finding]) -> Severity:
        """Determine the highest severity from a list of findings."""
        severity_order = [
            Severity.CRITICAL,
            Severity.HIGH,
            Severity.MEDIUM,
            Severity.LOW,
            Severity.INFO,
        ]
        for sev in severity_order:
            if any(f.severity == sev for f in findings):
                return sev
        return Severity.INFO
