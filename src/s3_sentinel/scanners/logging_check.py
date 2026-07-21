"""Scanner: Server access logging configuration."""

from __future__ import annotations

from typing import TYPE_CHECKING

from botocore.exceptions import ClientError

from s3_sentinel.models.findings import CheckCategory, Finding, Severity
from s3_sentinel.scanners.base import BaseScanner

if TYPE_CHECKING:
    from mypy_boto3_s3 import S3Client


class LoggingScanner(BaseScanner):
    """Check if server access logging is enabled and properly configured."""

    name = "logging_check"

    def __init__(self, client: S3Client) -> None:
        super().__init__(client)

    def scan_bucket(self, bucket_name: str) -> list[Finding]:
        """Check logging configuration."""
        findings: list[Finding] = []

        try:
            response = self.client.get_bucket_logging(Bucket=bucket_name)
        except ClientError as e:
            self.logger.warning("Error checking logging for %s: %s", bucket_name, e)
            return findings

        logging_config = response.get("LoggingEnabled")

        if logging_config is None:
            findings.append(
                Finding(
                    bucket_name=bucket_name,
                    category=CheckCategory.LOGGING,
                    severity=Severity.MEDIUM,
                    title="Server access logging disabled",
                    description=(
                        "Server access logging is not enabled. "
                        "Access to this bucket is not being audited."
                    ),
                    remediation="Enable server access logging to a separate logging bucket.",
                    resource_arn=f"arn:aws:s3:::{bucket_name}",
                    raw_score=50.0,
                )
            )
            return findings

        target_bucket = logging_config.get("TargetBucket", "")

        if target_bucket == bucket_name:
            findings.append(
                Finding(
                    bucket_name=bucket_name,
                    category=CheckCategory.LOGGING,
                    severity=Severity.MEDIUM,
                    title="Circular logging (logs to self)",
                    description=(
                        "Bucket logs are written to itself. "
                        "This creates an infinite loop and is not useful for auditing."
                    ),
                    remediation="Configure a separate bucket as the logging target.",
                    resource_arn=f"arn:aws:s3:::{bucket_name}",
                    raw_score=40.0,
                )
            )
        else:
            findings.append(
                Finding(
                    bucket_name=bucket_name,
                    category=CheckCategory.LOGGING,
                    severity=Severity.INFO,
                    title="Server access logging enabled",
                    description=f"Logging is enabled. Target: {target_bucket}",
                    resource_arn=f"arn:aws:s3:::{bucket_name}",
                    raw_score=0.0,
                )
            )

        return findings
