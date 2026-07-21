"""Pydantic models for scan findings."""

from __future__ import annotations

from datetime import UTC, datetime
from enum import StrEnum

from pydantic import BaseModel, Field


class Severity(StrEnum):
    """Risk severity levels."""

    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


class CheckCategory(StrEnum):
    """Scanner check categories."""

    PUBLIC_ACCESS = "public_access"
    BUCKET_POLICY = "bucket_policy"
    ACL = "acl"
    ENCRYPTION = "encryption"
    VERSIONING = "versioning"
    LOGGING = "logging"
    LIFECYCLE = "lifecycle"
    OBJECT_EXPOSURE = "object_exposure"


class Finding(BaseModel):
    """A single security finding for a bucket."""

    bucket_name: str
    category: CheckCategory
    severity: Severity
    title: str
    description: str
    remediation: str = ""
    resource_arn: str = ""
    raw_score: float = Field(default=0.0, ge=0.0, le=100.0)
    timestamp: datetime = Field(default_factory=lambda: datetime.now(UTC))

    @property
    def is_critical(self) -> bool:
        """Check if this finding is critical severity."""
        return self.severity == Severity.CRITICAL


class ObjectFinding(BaseModel):
    """A finding related to a specific object within a bucket."""

    bucket_name: str
    object_key: str
    severity: Severity
    title: str
    description: str
    is_public: bool = False
    content_type: str = ""
    size_bytes: int = 0
    last_modified: datetime | None = None
    timestamp: datetime = Field(default_factory=lambda: datetime.now(UTC))
