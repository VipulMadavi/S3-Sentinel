"""Risk scoring engine — computes weighted scores for bucket reports."""

from __future__ import annotations

import logging
from typing import TYPE_CHECKING

from s3_sentinel.models.findings import CheckCategory, ObjectFinding, Severity

if TYPE_CHECKING:
    from s3_sentinel.models.report import BucketReport, ScanResult
    from s3_sentinel.utils.config_loader import ScoringBands, ScoringConfig

logger = logging.getLogger("s3_sentinel.scoring")

# Mapping from CheckCategory to the config weight attribute name
_CATEGORY_TO_WEIGHT: dict[CheckCategory, str] = {
    CheckCategory.PUBLIC_ACCESS: "public_access",
    CheckCategory.BUCKET_POLICY: "bucket_policy",
    CheckCategory.ACL: "acl_exposure",
    CheckCategory.ENCRYPTION: "encryption",
    CheckCategory.VERSIONING: "versioning",
    CheckCategory.LOGGING: "logging",
    CheckCategory.LIFECYCLE: "lifecycle",
    CheckCategory.OBJECT_EXPOSURE: "data_sensitivity",
}

# Sensitivity multipliers based on detected data classification
_SENSITIVITY_MULTIPLIERS: dict[str, float] = {
    "high": 2.0,
    "medium": 1.5,
    "low": 1.0,
    "unknown": 1.2,
}

# Extensions considered high-sensitivity
_HIGH_SENSITIVITY_EXTENSIONS = frozenset(
    {".pem", ".key", ".pfx", ".p12", ".env", ".credentials", ".secret"}
)

# Extensions considered medium-sensitivity
_MEDIUM_SENSITIVITY_EXTENSIONS = frozenset(
    {".csv", ".xlsx", ".sql", ".db", ".bak", ".dump", ".tar.gz"}
)


class ScoringEngine:
    """Compute risk scores for bucket reports using configurable weights.

    The scoring formula:
        bucket_score = sum(max_check_score * weight) * sensitivity_multiplier
    Normalized to 0-100 and capped.
    """

    def __init__(self, config: ScoringConfig) -> None:
        self._config = config
        self._weights = config.weights
        self._bands = config.bands

    def score_report(self, report: BucketReport) -> None:
        """Score a single bucket report in place.

        Updates report.risk_score and report.severity.
        """
        raw_weighted_sum = self._compute_weighted_sum(report)
        multiplier = self._compute_sensitivity_multiplier(report.object_findings)

        # Normalize: max possible weighted sum is 10.0 (all checks score 10, weights sum to 1.0)
        # Scale to 0-100
        normalized = (raw_weighted_sum / 10.0) * 100.0
        final_score = min(100.0, normalized * multiplier)

        report.risk_score = round(final_score, 1)
        report.severity = self._score_to_severity(final_score)

        logger.debug(
            "Bucket '%s': raw=%.2f, multiplier=%.1f, final=%.1f (%s)",
            report.bucket_name,
            raw_weighted_sum,
            multiplier,
            final_score,
            report.severity,
        )

    def score_scan_result(self, result: ScanResult) -> None:
        """Score all bucket reports within a scan result."""
        for report in result.bucket_reports:
            self.score_report(report)

    def _compute_weighted_sum(self, report: BucketReport) -> float:
        """Compute the weighted sum of check scores.

        For each category, takes the maximum raw_score from all findings
        in that category, then multiplies by the category weight.

        Returns:
            Weighted sum (0.0 to 10.0 theoretical max).
        """
        # Collect max score per category
        category_scores: dict[CheckCategory, float] = {}
        for finding in report.findings:
            current_max = category_scores.get(finding.category, 0.0)
            # raw_score is 0-100 on the Finding model, but the design uses 0-10
            # Scanners store severity-based scores in raw_score (0-10 scale)
            category_scores[finding.category] = max(current_max, finding.raw_score)

        # Weighted sum
        total = 0.0
        for category, weight_attr in _CATEGORY_TO_WEIGHT.items():
            weight = getattr(self._weights, weight_attr)
            score = category_scores.get(category, 0.0)
            total += score * weight

        return total

    def _compute_sensitivity_multiplier(
        self, object_findings: list[ObjectFinding]
    ) -> float:
        """Determine sensitivity multiplier based on object findings.

        Classifies detected objects and returns the highest applicable multiplier.
        """
        if not object_findings:
            return _SENSITIVITY_MULTIPLIERS["unknown"]

        highest = "low"
        for obj in object_findings:
            classification = self._classify_object(obj.object_key)
            if classification == "high":
                return _SENSITIVITY_MULTIPLIERS["high"]  # Short-circuit
            if classification == "medium":
                highest = "medium"

        return _SENSITIVITY_MULTIPLIERS[highest]

    @staticmethod
    def _classify_object(object_key: str) -> str:
        """Classify an object key by sensitivity level.

        Returns:
            'high', 'medium', or 'low'.
        """
        key_lower = object_key.lower()

        # Check high-sensitivity extensions
        for ext in _HIGH_SENSITIVITY_EXTENSIONS:
            if key_lower.endswith(ext):
                return "high"

        # Check medium-sensitivity extensions
        for ext in _MEDIUM_SENSITIVITY_EXTENSIONS:
            if key_lower.endswith(ext):
                return "medium"

        return "low"

    def _score_to_severity(self, score: float) -> Severity:
        """Map a numeric score to a severity band."""
        return score_to_severity(score, self._bands)


def score_to_severity(score: float, bands: ScoringBands) -> Severity:
    """Map a numeric score (0-100) to a severity level.

    Args:
        score: The risk score.
        bands: Configured severity thresholds.

    Returns:
        The corresponding Severity level.
    """
    if score >= bands.critical:
        return Severity.CRITICAL
    if score >= bands.high:
        return Severity.HIGH
    if score >= bands.medium:
        return Severity.MEDIUM
    if score >= bands.low:
        return Severity.LOW
    return Severity.INFO
