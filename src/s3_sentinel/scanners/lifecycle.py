"""Scanner: Lifecycle rule configuration."""

from __future__ import annotations

from typing import TYPE_CHECKING

from botocore.exceptions import ClientError

from s3_sentinel.models.findings import CheckCategory, Finding, Severity
from s3_sentinel.scanners.base import BaseScanner

if TYPE_CHECKING:
    from mypy_boto3_s3 import S3Client


class LifecycleScanner(BaseScanner):
    """Check bucket lifecycle rules for data retention best practices."""

    name = "lifecycle"

    def __init__(self, client: S3Client) -> None:
        super().__init__(client)

    def scan_bucket(self, bucket_name: str) -> list[Finding]:
        """Check lifecycle configuration."""
        findings: list[Finding] = []

        try:
            response = self.client.get_bucket_lifecycle_configuration(Bucket=bucket_name)
            rules = response.get("Rules", [])
        except ClientError as e:
            error_code = e.response["Error"]["Code"]
            if error_code == "NoSuchLifecycleConfiguration":
                findings.append(
                    Finding(
                        bucket_name=bucket_name,
                        category=CheckCategory.LIFECYCLE,
                        severity=Severity.LOW,
                        title="No lifecycle rules configured",
                        description=(
                            "No lifecycle rules are configured. "
                            "Data is retained indefinitely with no automatic cleanup."
                        ),
                        remediation=(
                            "Add lifecycle rules to transition old data to cheaper storage "
                            "and clean up incomplete multipart uploads."
                        ),
                        resource_arn=f"arn:aws:s3:::{bucket_name}",
                        raw_score=30.0,
                    )
                )
                return findings
            self.logger.warning("Error checking lifecycle for %s: %s", bucket_name, e)
            return findings

        if not rules:
            findings.append(
                Finding(
                    bucket_name=bucket_name,
                    category=CheckCategory.LIFECYCLE,
                    severity=Severity.LOW,
                    title="No lifecycle rules configured",
                    description="Lifecycle configuration exists but contains no rules.",
                    remediation="Add lifecycle rules for data retention management.",
                    resource_arn=f"arn:aws:s3:::{bucket_name}",
                    raw_score=30.0,
                )
            )
            return findings

        # Check for incomplete multipart upload cleanup
        has_abort_multipart = any("AbortIncompleteMultipartUpload" in rule for rule in rules)

        if not has_abort_multipart:
            findings.append(
                Finding(
                    bucket_name=bucket_name,
                    category=CheckCategory.LIFECYCLE,
                    severity=Severity.LOW,
                    title="Incomplete multipart uploads not cleaned",
                    description=(
                        "No lifecycle rule aborts incomplete multipart uploads. "
                        "These fragments accumulate and incur storage costs."
                    ),
                    remediation="Add AbortIncompleteMultipartUpload rule (7 days recommended).",
                    resource_arn=f"arn:aws:s3:::{bucket_name}",
                    raw_score=20.0,
                )
            )

        # Check for aggressive deletion
        for rule in rules:
            if rule.get("Status") != "Enabled":
                continue
            expiration = rule.get("Expiration", {})
            days = expiration.get("Days")
            if days is not None and days < 30:
                findings.append(
                    Finding(
                        bucket_name=bucket_name,
                        category=CheckCategory.LIFECYCLE,
                        severity=Severity.LOW,
                        title=f"Aggressive deletion rule ({days} days)",
                        description=(
                            f"A lifecycle rule deletes objects after {days} days. "
                            "This may cause unintended data loss."
                        ),
                        remediation="Verify this short retention is intentional.",
                        resource_arn=f"arn:aws:s3:::{bucket_name}",
                        raw_score=30.0,
                    )
                )
                break  # Only report once

        # If we have rules and no issues found above, it's well-configured
        if not findings:
            findings.append(
                Finding(
                    bucket_name=bucket_name,
                    category=CheckCategory.LIFECYCLE,
                    severity=Severity.INFO,
                    title="Lifecycle rules configured",
                    description=f"Bucket has {len(rules)} lifecycle rule(s) configured.",
                    resource_arn=f"arn:aws:s3:::{bucket_name}",
                    raw_score=0.0,
                )
            )

        return findings
