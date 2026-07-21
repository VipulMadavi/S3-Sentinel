"""Pydantic models for scan reports and results."""

from __future__ import annotations

from datetime import UTC, datetime

from pydantic import BaseModel, Field, computed_field

from s3_sentinel.models.findings import Finding, ObjectFinding, Severity


class BucketReport(BaseModel):
    """Aggregated scan results for a single bucket."""

    bucket_name: str
    region: str = "unknown"
    findings: list[Finding] = Field(default_factory=list)
    object_findings: list[ObjectFinding] = Field(default_factory=list)
    risk_score: float = Field(default=0.0, ge=0.0, le=100.0)
    severity: Severity = Severity.INFO
    scanned_at: datetime = Field(default_factory=lambda: datetime.now(UTC))

    @computed_field  # type: ignore[prop-decorator]
    @property
    def total_findings(self) -> int:
        """Total number of findings (bucket + object level)."""
        return len(self.findings) + len(self.object_findings)

    @computed_field  # type: ignore[prop-decorator]
    @property
    def critical_count(self) -> int:
        """Number of critical findings."""
        return sum(1 for f in self.findings if f.is_critical)


class ScanResult(BaseModel):
    """Top-level result of a full scan run."""

    account_id: str = ""
    scan_start: datetime = Field(default_factory=lambda: datetime.now(UTC))
    scan_end: datetime | None = None
    buckets_scanned: int = 0
    bucket_reports: list[BucketReport] = Field(default_factory=list)
    errors: list[str] = Field(default_factory=list)

    @computed_field  # type: ignore[prop-decorator]
    @property
    def total_findings(self) -> int:
        """Sum of findings across all buckets."""
        return sum(r.total_findings for r in self.bucket_reports)

    @computed_field  # type: ignore[prop-decorator]
    @property
    def highest_severity(self) -> Severity:
        """The most severe finding across all buckets."""
        severity_order = [
            Severity.CRITICAL,
            Severity.HIGH,
            Severity.MEDIUM,
            Severity.LOW,
            Severity.INFO,
        ]
        for sev in severity_order:
            if any(r.severity == sev for r in self.bucket_reports):
                return sev
        return Severity.INFO

    def finalize(self) -> None:
        """Mark the scan as complete with end timestamp."""
        self.scan_end = datetime.now(UTC)
        self.buckets_scanned = len(self.bucket_reports)
