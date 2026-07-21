"""Scanner: Default encryption configuration."""

from __future__ import annotations

from typing import TYPE_CHECKING

from botocore.exceptions import ClientError

from s3_sentinel.models.findings import CheckCategory, Finding, Severity
from s3_sentinel.scanners.base import BaseScanner

if TYPE_CHECKING:
    from mypy_boto3_s3 import S3Client


class EncryptionScanner(BaseScanner):
    """Check bucket default encryption settings."""

    name = "encryption"

    def __init__(self, client: S3Client) -> None:
        super().__init__(client)

    def scan_bucket(self, bucket_name: str) -> list[Finding]:
        """Check default encryption and secure transport enforcement."""
        findings: list[Finding] = []

        self._check_default_encryption(bucket_name, findings)
        self._check_secure_transport(bucket_name, findings)

        return findings

    def _check_default_encryption(self, bucket_name: str, findings: list[Finding]) -> None:
        """Check if default encryption is configured."""
        try:
            response = self.client.get_bucket_encryption(Bucket=bucket_name)
            rules = response.get("ServerSideEncryptionConfiguration", {}).get("Rules", [])
        except ClientError as e:
            error_code = e.response["Error"]["Code"]
            if error_code == "ServerSideEncryptionConfigurationNotFoundError":
                findings.append(
                    Finding(
                        bucket_name=bucket_name,
                        category=CheckCategory.ENCRYPTION,
                        severity=Severity.HIGH,
                        title="No default encryption configured",
                        description=(
                            "The bucket has no default encryption. "
                            "Objects uploaded without explicit encryption "
                            "will be stored unencrypted."
                        ),
                        remediation="Enable default encryption (SSE-S3 or SSE-KMS).",
                        resource_arn=f"arn:aws:s3:::{bucket_name}",
                        raw_score=70.0,
                    )
                )
                return
            self.logger.warning("Error checking encryption for %s: %s", bucket_name, e)
            return

        if not rules:
            findings.append(
                Finding(
                    bucket_name=bucket_name,
                    category=CheckCategory.ENCRYPTION,
                    severity=Severity.HIGH,
                    title="No default encryption configured",
                    description="Encryption configuration exists but has no rules.",
                    remediation="Enable default encryption (SSE-S3 or SSE-KMS).",
                    resource_arn=f"arn:aws:s3:::{bucket_name}",
                    raw_score=70.0,
                )
            )
            return

        # Check the algorithm
        for rule in rules:
            apply_default = rule.get("ApplyServerSideEncryptionByDefault", {})
            algorithm = apply_default.get("SSEAlgorithm", "")
            kms_key = apply_default.get("KMSMasterKeyID", "")

            if algorithm == "aws:kms" and kms_key:
                findings.append(
                    Finding(
                        bucket_name=bucket_name,
                        category=CheckCategory.ENCRYPTION,
                        severity=Severity.INFO,
                        title="SSE-KMS encryption with dedicated key",
                        description=f"Bucket uses SSE-KMS with key: {kms_key[:20]}...",
                        resource_arn=f"arn:aws:s3:::{bucket_name}",
                        raw_score=0.0,
                    )
                )
            elif algorithm == "aws:kms":
                findings.append(
                    Finding(
                        bucket_name=bucket_name,
                        category=CheckCategory.ENCRYPTION,
                        severity=Severity.INFO,
                        title="SSE-KMS encryption (AWS managed key)",
                        description="Bucket uses SSE-KMS with the default AWS managed key.",
                        resource_arn=f"arn:aws:s3:::{bucket_name}",
                        raw_score=5.0,
                    )
                )
            elif algorithm == "AES256":
                findings.append(
                    Finding(
                        bucket_name=bucket_name,
                        category=CheckCategory.ENCRYPTION,
                        severity=Severity.LOW,
                        title="SSE-S3 encryption (AES256)",
                        description=(
                            "Bucket uses SSE-S3 (AES256). This provides encryption "
                            "but with AWS-managed keys (less control than KMS)."
                        ),
                        remediation="Consider upgrading to SSE-KMS for better key control.",
                        resource_arn=f"arn:aws:s3:::{bucket_name}",
                        raw_score=30.0,
                    )
                )

    def _check_secure_transport(self, bucket_name: str, findings: list[Finding]) -> None:
        """Check if bucket policy enforces HTTPS (aws:SecureTransport)."""
        try:
            response = self.client.get_bucket_policy(Bucket=bucket_name)
            policy_str = response["Policy"]
        except ClientError:
            # No policy — can't enforce secure transport via policy
            findings.append(
                Finding(
                    bucket_name=bucket_name,
                    category=CheckCategory.ENCRYPTION,
                    severity=Severity.MEDIUM,
                    title="No HTTPS enforcement (aws:SecureTransport)",
                    description=(
                        "No bucket policy exists to deny HTTP requests. "
                        "Data may be transmitted unencrypted in transit."
                    ),
                    remediation=(
                        "Add a policy with Condition: "
                        '{"Bool": {"aws:SecureTransport": "false"}} → Deny.'
                    ),
                    resource_arn=f"arn:aws:s3:::{bucket_name}",
                    raw_score=50.0,
                )
            )
            return

        if "aws:SecureTransport" in policy_str:
            # Policy references SecureTransport — likely enforced
            findings.append(
                Finding(
                    bucket_name=bucket_name,
                    category=CheckCategory.ENCRYPTION,
                    severity=Severity.INFO,
                    title="HTTPS enforcement detected",
                    description="Bucket policy references aws:SecureTransport condition.",
                    resource_arn=f"arn:aws:s3:::{bucket_name}",
                    raw_score=0.0,
                )
            )
        else:
            findings.append(
                Finding(
                    bucket_name=bucket_name,
                    category=CheckCategory.ENCRYPTION,
                    severity=Severity.MEDIUM,
                    title="No HTTPS enforcement (aws:SecureTransport)",
                    description=(
                        "Bucket policy exists but does not enforce HTTPS. "
                        "Data may be transmitted unencrypted in transit."
                    ),
                    remediation=(
                        "Add a Deny statement with Condition: "
                        '{"Bool": {"aws:SecureTransport": "false"}}.'
                    ),
                    resource_arn=f"arn:aws:s3:::{bucket_name}",
                    raw_score=50.0,
                )
            )
