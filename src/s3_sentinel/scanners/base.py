"""Base scanner interface — all scanners implement this contract."""

from __future__ import annotations

import logging
from abc import ABC, abstractmethod
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from mypy_boto3_s3 import S3Client

    from s3_sentinel.models.findings import Finding


class BaseScanner(ABC):
    """Abstract base class for all scanners.

    Each scanner checks one security concern and returns findings.
    Follows Single Responsibility — one scanner, one concern.
    """

    name: str = "base"

    def __init__(self, client: S3Client) -> None:
        self.client = client
        self.logger = logging.getLogger(f"s3_sentinel.scanners.{self.name}")

    @abstractmethod
    def scan_bucket(self, bucket_name: str) -> list[Finding]:
        """Scan a single bucket and return findings.

        Args:
            bucket_name: Name of the S3 bucket to scan.

        Returns:
            List of findings (may be empty if no issues detected).
        """
        ...
