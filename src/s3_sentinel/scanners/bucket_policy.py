"""Scanner: Bucket policy analysis."""

from __future__ import annotations

import json
from typing import TYPE_CHECKING, Any

from botocore.exceptions import ClientError

from s3_sentinel.models.findings import CheckCategory, Finding, Severity
from s3_sentinel.scanners.base import BaseScanner

if TYPE_CHECKING:
    from mypy_boto3_s3 import S3Client


class BucketPolicyScanner(BaseScanner):
    """Analyze bucket policy for overly permissive access."""

    name = "bucket_policy"

    def __init__(self, client: S3Client) -> None:
        super().__init__(client)

    def scan_bucket(self, bucket_name: str) -> list[Finding]:
        """Check bucket policy for dangerous patterns."""
        findings: list[Finding] = []

        try:
            response = self.client.get_bucket_policy(Bucket=bucket_name)
            policy_str = response["Policy"]
        except ClientError as e:
            error_code = e.response["Error"]["Code"]
            if error_code == "NoSuchBucketPolicy":
                # No policy is acceptable (not a finding)
                return findings
            self.logger.warning("Error getting policy for %s: %s", bucket_name, e)
            return findings

        try:
            policy: dict[str, Any] = json.loads(policy_str)
        except json.JSONDecodeError:
            findings.append(
                Finding(
                    bucket_name=bucket_name,
                    category=CheckCategory.BUCKET_POLICY,
                    severity=Severity.MEDIUM,
                    title="Malformed bucket policy",
                    description="The bucket policy is not valid JSON.",
                    remediation="Review and fix the bucket policy document.",
                    resource_arn=f"arn:aws:s3:::{bucket_name}",
                    raw_score=50.0,
                )
            )
            return findings

        statements = policy.get("Statement", [])
        for stmt in statements:
            self._analyze_statement(bucket_name, stmt, findings)

        return findings

    def _analyze_statement(
        self, bucket_name: str, stmt: dict[str, Any], findings: list[Finding]
    ) -> None:
        """Analyze a single policy statement for risky patterns."""
        effect = stmt.get("Effect", "")
        if effect != "Allow":
            return

        principal = stmt.get("Principal", "")
        actions = stmt.get("Action", [])
        condition = stmt.get("Condition")

        if isinstance(actions, str):
            actions = [actions]

        is_wildcard_principal = self._is_wildcard_principal(principal)

        if not is_wildcard_principal:
            return

        has_conditions = condition is not None and len(condition) > 0
        has_wildcard_action = any(a in ("s3:*", "*") for a in actions)
        has_get_action = any("Get" in a or "List" in a for a in actions)

        if has_wildcard_action and not has_conditions:
            findings.append(
                Finding(
                    bucket_name=bucket_name,
                    category=CheckCategory.BUCKET_POLICY,
                    severity=Severity.CRITICAL,
                    title="Wildcard principal with full S3 access",
                    description=(
                        "Policy grants s3:* to Principal '*' with no conditions. "
                        "Anyone on the internet has full access."
                    ),
                    remediation=(
                        "Restrict the principal to specific accounts/roles, "
                        "or add conditions (IP, VPC endpoint)."
                    ),
                    resource_arn=f"arn:aws:s3:::{bucket_name}",
                    raw_score=100.0,
                )
            )
        elif has_get_action and not has_conditions:
            findings.append(
                Finding(
                    bucket_name=bucket_name,
                    category=CheckCategory.BUCKET_POLICY,
                    severity=Severity.HIGH,
                    title="Wildcard principal with read access",
                    description=(
                        "Policy grants read access (GetObject/ListBucket) "
                        "to Principal '*' with no conditions."
                    ),
                    remediation="Add conditions (source IP, VPC) or restrict the principal.",
                    resource_arn=f"arn:aws:s3:::{bucket_name}",
                    raw_score=80.0,
                )
            )
        elif is_wildcard_principal and has_conditions:
            findings.append(
                Finding(
                    bucket_name=bucket_name,
                    category=CheckCategory.BUCKET_POLICY,
                    severity=Severity.LOW,
                    title="Wildcard principal with conditions",
                    description=(
                        "Policy grants access to Principal '*' but has "
                        "restrictive conditions (IP/VPC). Review conditions."
                    ),
                    remediation="Verify conditions are sufficiently restrictive.",
                    resource_arn=f"arn:aws:s3:::{bucket_name}",
                    raw_score=30.0,
                )
            )

    @staticmethod
    def _is_wildcard_principal(principal: Any) -> bool:
        """Check if the principal is a wildcard (*) in any form."""
        if principal == "*":
            return True
        if isinstance(principal, dict):
            aws_principal = principal.get("AWS", "")
            if aws_principal == "*":
                return True
            if isinstance(aws_principal, list) and "*" in aws_principal:
                return True
        return False
