"""Scanner: Block Public Access settings."""

from __future__ import annotations

from typing import TYPE_CHECKING

from botocore.exceptions import ClientError

from s3_sentinel.models.findings import CheckCategory, Finding, Severity
from s3_sentinel.scanners.base import BaseScanner

if TYPE_CHECKING:
    from mypy_boto3_s3 import S3Client


class PublicAccessScanner(BaseScanner):
    """Check Block Public Access configuration for a bucket."""

    name = "public_access"

    def __init__(self, client: S3Client) -> None:
        super().__init__(client)

    def scan_bucket(self, bucket_name: str) -> list[Finding]:
        """Check if Block Public Access is fully enabled."""
        findings: list[Finding] = []

        try:
            response = self.client.get_public_access_block(Bucket=bucket_name)
            config = response["PublicAccessBlockConfiguration"]
        except ClientError as e:
            error_code = e.response["Error"]["Code"]
            if error_code == "NoSuchPublicAccessBlockConfiguration":
                # No BPA config means all public access is allowed
                findings.append(
                    Finding(
                        bucket_name=bucket_name,
                        category=CheckCategory.PUBLIC_ACCESS,
                        severity=Severity.CRITICAL,
                        title="Block Public Access not configured",
                        description=(
                            "No Block Public Access configuration exists. "
                            "The bucket may be publicly accessible."
                        ),
                        remediation=(
                            "Enable all four Block Public Access settings: "
                            "BlockPublicAcls, IgnorePublicAcls, "
                            "BlockPublicPolicy, RestrictPublicBuckets."
                        ),
                        resource_arn=f"arn:aws:s3:::{bucket_name}",
                        raw_score=90.0,
                    )
                )
                return findings
            self.logger.warning("Error checking public access for %s: %s", bucket_name, e)
            return findings

        # Check each setting
        settings = {
            "BlockPublicAcls": config.get("BlockPublicAcls", False),
            "IgnorePublicAcls": config.get("IgnorePublicAcls", False),
            "BlockPublicPolicy": config.get("BlockPublicPolicy", False),
            "RestrictPublicBuckets": config.get("RestrictPublicBuckets", False),
        }

        disabled = [k for k, v in settings.items() if not v]

        if len(disabled) == 4:
            findings.append(
                Finding(
                    bucket_name=bucket_name,
                    category=CheckCategory.PUBLIC_ACCESS,
                    severity=Severity.CRITICAL,
                    title="All Block Public Access settings disabled",
                    description=(
                        "All four Block Public Access settings are disabled. "
                        "This bucket is fully exposed to public access."
                    ),
                    remediation="Enable all Block Public Access settings.",
                    resource_arn=f"arn:aws:s3:::{bucket_name}",
                    raw_score=95.0,
                )
            )
        elif disabled:
            findings.append(
                Finding(
                    bucket_name=bucket_name,
                    category=CheckCategory.PUBLIC_ACCESS,
                    severity=Severity.HIGH,
                    title="Block Public Access partially disabled",
                    description=(
                        f"The following settings are disabled: {', '.join(disabled)}. "
                        "This may allow public access under certain conditions."
                    ),
                    remediation=f"Enable: {', '.join(disabled)}.",
                    resource_arn=f"arn:aws:s3:::{bucket_name}",
                    raw_score=70.0,
                )
            )
        else:
            findings.append(
                Finding(
                    bucket_name=bucket_name,
                    category=CheckCategory.PUBLIC_ACCESS,
                    severity=Severity.INFO,
                    title="Block Public Access fully enabled",
                    description="All four Block Public Access settings are enabled.",
                    resource_arn=f"arn:aws:s3:::{bucket_name}",
                    raw_score=0.0,
                )
            )

        return findings
