"""Scanner: Bucket ACL analysis."""

from __future__ import annotations

from typing import TYPE_CHECKING

from botocore.exceptions import ClientError

from s3_sentinel.models.findings import CheckCategory, Finding, Severity
from s3_sentinel.scanners.base import BaseScanner

if TYPE_CHECKING:
    from mypy_boto3_s3 import S3Client

# Well-known ACL group URIs
_ALL_USERS = "http://acs.amazonaws.com/groups/global/AllUsers"
_AUTHENTICATED_USERS = "http://acs.amazonaws.com/groups/global/AuthenticatedUsers"
_LOG_DELIVERY = "http://acs.amazonaws.com/groups/s3/LogDelivery"


class ACLScanner(BaseScanner):
    """Check bucket ACL for dangerous grants."""

    name = "acl"

    def __init__(self, client: S3Client) -> None:
        super().__init__(client)

    def scan_bucket(self, bucket_name: str) -> list[Finding]:
        """Check bucket ACL for public or overly broad grants."""
        findings: list[Finding] = []

        try:
            response = self.client.get_bucket_acl(Bucket=bucket_name)
        except ClientError as e:
            self.logger.warning("Error getting ACL for %s: %s", bucket_name, e)
            return findings

        grants = response.get("Grants", [])
        owner_id = response.get("Owner", {}).get("ID", "")

        for grant in grants:
            grantee = grant.get("Grantee", {})
            permission = grant.get("Permission", "")
            grantee_type = grantee.get("Type", "")
            uri = grantee.get("URI", "")
            grantee_id = grantee.get("ID", "")

            # Skip owner grants — those are normal
            if grantee_type == "CanonicalUser" and grantee_id == owner_id:
                continue

            if uri == _ALL_USERS:
                self._handle_all_users_grant(bucket_name, permission, findings)
            elif uri == _AUTHENTICATED_USERS:
                self._handle_authenticated_users_grant(bucket_name, permission, findings)
            elif uri == _LOG_DELIVERY:
                # Log delivery is expected, not a finding
                continue
            elif grantee_type == "CanonicalUser" and grantee_id != owner_id:
                findings.append(
                    Finding(
                        bucket_name=bucket_name,
                        category=CheckCategory.ACL,
                        severity=Severity.MEDIUM,
                        title="ACL grants access to unknown account",
                        description=(
                            f"ACL grants {permission} to canonical user "
                            f"{grantee_id[:12]}... which is not the bucket owner."
                        ),
                        remediation="Verify this account should have access.",
                        resource_arn=f"arn:aws:s3:::{bucket_name}",
                        raw_score=50.0,
                    )
                )

        return findings

    def _handle_all_users_grant(
        self, bucket_name: str, permission: str, findings: list[Finding]
    ) -> None:
        """Handle a grant to the AllUsers (public internet) group."""
        if permission in ("WRITE", "FULL_CONTROL"):
            findings.append(
                Finding(
                    bucket_name=bucket_name,
                    category=CheckCategory.ACL,
                    severity=Severity.CRITICAL,
                    title=f"Public WRITE/FULL_CONTROL via ACL ({permission})",
                    description=(
                        f"ACL grants {permission} to AllUsers. "
                        "Anyone on the internet can write to this bucket."
                    ),
                    remediation="Remove the AllUsers grant immediately.",
                    resource_arn=f"arn:aws:s3:::{bucket_name}",
                    raw_score=100.0,
                )
            )
        elif permission in ("READ", "READ_ACP"):
            findings.append(
                Finding(
                    bucket_name=bucket_name,
                    category=CheckCategory.ACL,
                    severity=Severity.HIGH,
                    title=f"Public READ via ACL ({permission})",
                    description=(
                        f"ACL grants {permission} to AllUsers. "
                        "Anyone on the internet can read bucket contents."
                    ),
                    remediation="Remove the AllUsers grant or use Block Public Access.",
                    resource_arn=f"arn:aws:s3:::{bucket_name}",
                    raw_score=80.0,
                )
            )

    def _handle_authenticated_users_grant(
        self, bucket_name: str, permission: str, findings: list[Finding]
    ) -> None:
        """Handle a grant to the AuthenticatedUsers group."""
        findings.append(
            Finding(
                bucket_name=bucket_name,
                category=CheckCategory.ACL,
                severity=Severity.MEDIUM,
                title=f"ACL grants {permission} to any AWS account",
                description=(
                    f"ACL grants {permission} to AuthenticatedUsers. "
                    "Any AWS account holder (not just your org) can access this bucket."
                ),
                remediation="Remove the AuthenticatedUsers grant.",
                resource_arn=f"arn:aws:s3:::{bucket_name}",
                raw_score=60.0,
            )
        )
