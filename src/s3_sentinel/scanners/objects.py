"""Scanner: Object-level public access detection."""

from __future__ import annotations

import re
from typing import TYPE_CHECKING

from botocore.exceptions import ClientError

from s3_sentinel.models.findings import CheckCategory, Finding, ObjectFinding, Severity
from s3_sentinel.scanners.base import BaseScanner

if TYPE_CHECKING:
    from mypy_boto3_s3 import S3Client

# Well-known ACL group URIs
_ALL_USERS = "http://acs.amazonaws.com/groups/global/AllUsers"
_AUTHENTICATED_USERS = "http://acs.amazonaws.com/groups/global/AuthenticatedUsers"

# Default sensitive patterns
_DEFAULT_SENSITIVE_EXTENSIONS = (
    ".pem",
    ".key",
    ".pfx",
    ".p12",
    ".env",
    ".credentials",
    ".secret",
    ".csv",
    ".xlsx",
    ".sql",
    ".db",
    ".bak",
    ".dump",
)
_DEFAULT_SENSITIVE_PATTERNS = (
    r"password",
    r"credential",
    r"secret",
    r"private",
    r"backup",
    r"dump",
    r"ssn",
    r"credit.?card",
    r"bank",
)


class ObjectScanner(BaseScanner):
    """Check individual objects for public access and sensitivity."""

    name = "objects"

    def __init__(
        self,
        client: S3Client,
        max_objects: int = 1000,
        sensitive_extensions: list[str] | None = None,
        sensitive_patterns: list[str] | None = None,
    ) -> None:
        super().__init__(client)
        self.max_objects = max_objects
        self.sensitive_extensions = sensitive_extensions or list(_DEFAULT_SENSITIVE_EXTENSIONS)
        self.sensitive_patterns = [
            re.compile(p, re.IGNORECASE)
            for p in (sensitive_patterns or list(_DEFAULT_SENSITIVE_PATTERNS))
        ]

    def scan_bucket(self, bucket_name: str) -> list[Finding]:
        """Scan objects in a bucket for public ACLs.

        Note: Returns Finding (not ObjectFinding) to match BaseScanner interface.
        ObjectFinding details are embedded in the description.
        """
        findings: list[Finding] = []
        public_objects: list[ObjectFinding] = []

        try:
            paginator = self.client.get_paginator("list_objects_v2")
            pages = paginator.paginate(
                Bucket=bucket_name,
                PaginationConfig={"MaxItems": self.max_objects},
            )

            for page in pages:
                for obj in page.get("Contents", []):
                    key = obj.get("Key", "")
                    obj_finding = self._check_object_acl(bucket_name, key)
                    if obj_finding:
                        public_objects.append(obj_finding)

        except ClientError as e:
            self.logger.warning("Error listing objects for %s: %s", bucket_name, e)
            return findings

        if not public_objects:
            return findings

        # Summarize public objects as bucket-level findings
        sensitive_public = [o for o in public_objects if self._is_sensitive(o.object_key)]
        non_sensitive_public = [o for o in public_objects if not self._is_sensitive(o.object_key)]

        if sensitive_public:
            keys_sample = ", ".join(o.object_key for o in sensitive_public[:5])
            findings.append(
                Finding(
                    bucket_name=bucket_name,
                    category=CheckCategory.OBJECT_EXPOSURE,
                    severity=Severity.CRITICAL,
                    title=f"{len(sensitive_public)} sensitive object(s) publicly accessible",
                    description=(
                        f"Public objects matching sensitivity patterns: {keys_sample}"
                        + ("..." if len(sensitive_public) > 5 else "")
                    ),
                    remediation="Remove public ACLs from sensitive objects immediately.",
                    resource_arn=f"arn:aws:s3:::{bucket_name}",
                    raw_score=100.0,
                )
            )

        if non_sensitive_public:
            findings.append(
                Finding(
                    bucket_name=bucket_name,
                    category=CheckCategory.OBJECT_EXPOSURE,
                    severity=Severity.HIGH,
                    title=f"{len(non_sensitive_public)} object(s) publicly accessible",
                    description=(
                        f"{len(non_sensitive_public)} objects have public ACLs "
                        f"(checked up to {self.max_objects} objects)."
                    ),
                    remediation="Review and remove public ACLs from objects.",
                    resource_arn=f"arn:aws:s3:::{bucket_name}",
                    raw_score=80.0,
                )
            )

        return findings

    def _check_object_acl(self, bucket_name: str, key: str) -> ObjectFinding | None:
        """Check a single object's ACL for public grants."""
        try:
            acl_response = self.client.get_object_acl(Bucket=bucket_name, Key=key)
        except ClientError:
            return None

        grants = acl_response.get("Grants", [])
        for grant in grants:
            grantee = grant.get("Grantee", {})
            uri = grantee.get("URI", "")
            if uri in (_ALL_USERS, _AUTHENTICATED_USERS):
                return ObjectFinding(
                    bucket_name=bucket_name,
                    object_key=key,
                    severity=Severity.HIGH,
                    title="Object has public ACL",
                    description=f"Object '{key}' is accessible via public ACL grant.",
                    is_public=True,
                )

        return None

    def _is_sensitive(self, key: str) -> bool:
        """Check if an object key matches sensitivity patterns."""
        lower_key = key.lower()
        # Check extensions
        for ext in self.sensitive_extensions:
            if lower_key.endswith(ext):
                return True
        # Check regex patterns
        return any(pattern.search(lower_key) for pattern in self.sensitive_patterns)
