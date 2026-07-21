"""Scanner: Bucket versioning status."""

from __future__ import annotations

from typing import TYPE_CHECKING

from botocore.exceptions import ClientError

from s3_sentinel.models.findings import CheckCategory, Finding, Severity
from s3_sentinel.scanners.base import BaseScanner

if TYPE_CHECKING:
    from mypy_boto3_s3 import S3Client


class VersioningScanner(BaseScanner):
    """Check bucket versioning and MFA Delete configuration."""

    name = "versioning"

    def __init__(self, client: S3Client) -> None:
        super().__init__(client)

    def scan_bucket(self, bucket_name: str) -> list[Finding]:
        """Check versioning status."""
        findings: list[Finding] = []

        try:
            response = self.client.get_bucket_versioning(Bucket=bucket_name)
        except ClientError as e:
            self.logger.warning("Error checking versioning for %s: %s", bucket_name, e)
            return findings

        status = response.get("Status", "")
        mfa_delete = response.get("MFADelete", "")

        if status == "Suspended":
            findings.append(
                Finding(
                    bucket_name=bucket_name,
                    category=CheckCategory.VERSIONING,
                    severity=Severity.HIGH,
                    title="Versioning suspended",
                    description=(
                        "Versioning was previously enabled but is now suspended. "
                        "This may indicate a compromise or misconfiguration."
                    ),
                    remediation="Re-enable versioning. Investigate why it was suspended.",
                    resource_arn=f"arn:aws:s3:::{bucket_name}",
                    raw_score=70.0,
                )
            )
        elif status == "Enabled":
            if mfa_delete == "Enabled":
                findings.append(
                    Finding(
                        bucket_name=bucket_name,
                        category=CheckCategory.VERSIONING,
                        severity=Severity.INFO,
                        title="Versioning enabled with MFA Delete",
                        description="Versioning is enabled and MFA Delete is active.",
                        resource_arn=f"arn:aws:s3:::{bucket_name}",
                        raw_score=0.0,
                    )
                )
            else:
                findings.append(
                    Finding(
                        bucket_name=bucket_name,
                        category=CheckCategory.VERSIONING,
                        severity=Severity.LOW,
                        title="Versioning enabled, MFA Delete not enabled",
                        description=(
                            "Versioning is enabled but MFA Delete is not. "
                            "Objects can be permanently deleted without MFA."
                        ),
                        remediation="Enable MFA Delete for additional protection.",
                        resource_arn=f"arn:aws:s3:::{bucket_name}",
                        raw_score=20.0,
                    )
                )
        else:
            # Status is empty — versioning never enabled
            findings.append(
                Finding(
                    bucket_name=bucket_name,
                    category=CheckCategory.VERSIONING,
                    severity=Severity.LOW,
                    title="Versioning not enabled",
                    description=("Versioning is not enabled. Deleted objects cannot be recovered."),
                    remediation="Enable versioning to protect against accidental deletion.",
                    resource_arn=f"arn:aws:s3:::{bucket_name}",
                    raw_score=30.0,
                )
            )

        return findings
