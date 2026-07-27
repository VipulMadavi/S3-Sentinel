"""Tests for the scoring engine."""

from __future__ import annotations

import pytest

from s3_sentinel.models.findings import (
    CheckCategory,
    Finding,
    ObjectFinding,
    Severity,
)
from s3_sentinel.models.report import BucketReport
from s3_sentinel.scoring.engine import ScoringEngine, score_to_severity
from s3_sentinel.utils.config_loader import ScoringBands, ScoringConfig, ScoringWeights


@pytest.fixture
def default_config() -> ScoringConfig:
    """Default scoring config matching settings.toml."""
    return ScoringConfig(
        weights=ScoringWeights(),
        bands=ScoringBands(),
    )


@pytest.fixture
def engine(default_config: ScoringConfig) -> ScoringEngine:
    """Scoring engine with default config."""
    return ScoringEngine(default_config)


def _make_finding(
    bucket: str,
    category: CheckCategory,
    severity: Severity,
    raw_score: float,
) -> Finding:
    """Helper to create a Finding with minimal fields."""
    return Finding(
        bucket_name=bucket,
        category=category,
        severity=severity,
        title=f"Test {category}",
        description="Test finding",
        raw_score=raw_score,
    )


def _make_object_finding(bucket: str, key: str) -> ObjectFinding:
    """Helper to create an ObjectFinding."""
    return ObjectFinding(
        bucket_name=bucket,
        object_key=key,
        severity=Severity.HIGH,
        title="Exposed object",
        description="Object is public",
        is_public=True,
    )


class TestScoreToSeverity:
    """Test severity band mapping."""

    @pytest.mark.parametrize(
        ("score", "expected"),
        [
            (100.0, Severity.CRITICAL),
            (80.0, Severity.CRITICAL),
            (79.9, Severity.HIGH),
            (60.0, Severity.HIGH),
            (59.9, Severity.MEDIUM),
            (40.0, Severity.MEDIUM),
            (39.9, Severity.LOW),
            (20.0, Severity.LOW),
            (19.9, Severity.INFO),
            (0.0, Severity.INFO),
        ],
    )
    def test_default_bands(self, score: float, expected: Severity) -> None:
        bands = ScoringBands()
        assert score_to_severity(score, bands) == expected

    def test_custom_bands(self) -> None:
        bands = ScoringBands(critical=90, high=70, medium=50, low=30)
        assert score_to_severity(85.0, bands) == Severity.HIGH
        assert score_to_severity(90.0, bands) == Severity.CRITICAL


class TestScoringEngineBasic:
    """Basic scoring engine behavior."""

    def test_empty_report_gets_zero_score(self, engine: ScoringEngine) -> None:
        """A bucket with no findings should get score 0 and INFO severity."""
        report = BucketReport(bucket_name="clean-bucket")
        engine.score_report(report)
        assert report.risk_score == 0.0
        assert report.severity == Severity.INFO

    def test_single_finding_weighted(self, engine: ScoringEngine) -> None:
        """A single public_access finding with score 10 → 10*0.30 = 3.0 → 30%."""
        report = BucketReport(
            bucket_name="test-bucket",
            findings=[
                _make_finding("test-bucket", CheckCategory.PUBLIC_ACCESS, Severity.CRITICAL, 10.0),
            ],
        )
        engine.score_report(report)
        # raw_weighted = 10 * 0.30 = 3.0
        # normalized = (3.0 / 10) * 100 = 30.0
        # multiplier = 1.2 (unknown, no object findings)
        # final = min(100, 30.0 * 1.2) = 36.0
        assert report.risk_score == 36.0
        assert report.severity == Severity.LOW

    def test_max_score_per_category_used(self, engine: ScoringEngine) -> None:
        """When multiple findings in same category, the max score is used."""
        report = BucketReport(
            bucket_name="test-bucket",
            findings=[
                _make_finding("test-bucket", CheckCategory.ACL, Severity.MEDIUM, 5.0),
                _make_finding("test-bucket", CheckCategory.ACL, Severity.HIGH, 8.0),
            ],
        )
        engine.score_report(report)
        # Should use score 8 (not 5) for ACL
        # raw_weighted = 8 * 0.15 = 1.2
        # normalized = (1.2 / 10) * 100 = 12.0
        # multiplier = 1.2
        # final = min(100, 12.0 * 1.2) = 14.4
        assert report.risk_score == 14.4
        assert report.severity == Severity.INFO


class TestScoringEngineDesignExamples:
    """Test cases matching the examples from docs/RISK_SCORING.md."""

    def test_public_bucket_with_sensitive_data(self, engine: ScoringEngine) -> None:
        """Example 1: Public bucket with .pem files → CRITICAL."""
        bucket = "exposed-bucket"
        report = BucketReport(
            bucket_name=bucket,
            findings=[
                _make_finding(bucket, CheckCategory.PUBLIC_ACCESS, Severity.CRITICAL, 10.0),
                _make_finding(bucket, CheckCategory.BUCKET_POLICY, Severity.HIGH, 8.0),
                _make_finding(bucket, CheckCategory.ACL, Severity.HIGH, 8.0),
                _make_finding(bucket, CheckCategory.ENCRYPTION, Severity.HIGH, 7.0),
                _make_finding(bucket, CheckCategory.VERSIONING, Severity.MEDIUM, 5.0),
                _make_finding(bucket, CheckCategory.LOGGING, Severity.MEDIUM, 5.0),
                _make_finding(bucket, CheckCategory.LIFECYCLE, Severity.MEDIUM, 5.0),
            ],
            object_findings=[
                _make_object_finding(bucket, "secrets/server.pem"),
            ],
        )
        engine.score_report(report)

        # raw_weighted = 10*0.30 + 8*0.20 + 8*0.15 + 7*0.15 + 5*0.05 + 5*0.05 + 5*0.05
        #             = 3.0 + 1.6 + 1.2 + 1.05 + 0.25 + 0.25 + 0.25 = 7.60
        # normalized = (7.60 / 10) * 100 = 76.0
        # multiplier = 2.0 (.pem = high sensitivity)
        # final = min(100, 76.0 * 2.0) = 100.0
        assert report.risk_score == 100.0
        assert report.severity == Severity.CRITICAL

    def test_private_bucket_no_encryption(self, engine: ScoringEngine) -> None:
        """Example 2: Private bucket, no encryption → LOW."""
        report = BucketReport(
            bucket_name="private-bucket",
            findings=[
                _make_finding("private-bucket", CheckCategory.ENCRYPTION, Severity.HIGH, 7.0),
                _make_finding("private-bucket", CheckCategory.VERSIONING, Severity.MEDIUM, 5.0),
                _make_finding("private-bucket", CheckCategory.LOGGING, Severity.MEDIUM, 5.0),
                _make_finding("private-bucket", CheckCategory.LIFECYCLE, Severity.LOW, 3.0),
            ],
        )
        engine.score_report(report)

        # raw_weighted = 7*0.15 + 5*0.05 + 5*0.05 + 3*0.05
        #             = 1.05 + 0.25 + 0.25 + 0.15 = 1.70
        # normalized = (1.70 / 10) * 100 = 17.0
        # multiplier = 1.2 (unknown — no object findings)
        # final = min(100, 17.0 * 1.2) = 20.4
        assert report.risk_score == 20.4
        assert report.severity == Severity.LOW

    def test_well_configured_bucket(self, engine: ScoringEngine) -> None:
        """Example 3: Well-configured bucket → INFO (score 0)."""
        report = BucketReport(bucket_name="good-bucket")
        engine.score_report(report)
        assert report.risk_score == 0.0
        assert report.severity == Severity.INFO


class TestSensitivityMultiplier:
    """Test sensitivity classification logic."""

    def test_high_sensitivity_pem(self, engine: ScoringEngine) -> None:
        """A .pem file triggers 2.0 multiplier."""
        report = BucketReport(
            bucket_name="test",
            findings=[
                _make_finding("test", CheckCategory.ENCRYPTION, Severity.HIGH, 7.0),
            ],
            object_findings=[
                _make_object_finding("test", "keys/private.pem"),
            ],
        )
        engine.score_report(report)
        # normalized = (7*0.15 / 10) * 100 = 10.5
        # multiplier = 2.0
        # final = 10.5 * 2.0 = 21.0
        assert report.risk_score == 21.0

    def test_high_sensitivity_env(self, engine: ScoringEngine) -> None:
        """A .env file triggers 2.0 multiplier."""
        report = BucketReport(
            bucket_name="test",
            findings=[
                _make_finding("test", CheckCategory.ENCRYPTION, Severity.HIGH, 7.0),
            ],
            object_findings=[
                _make_object_finding("test", "config/.env"),
            ],
        )
        engine.score_report(report)
        assert report.risk_score == 21.0

    def test_medium_sensitivity_csv(self, engine: ScoringEngine) -> None:
        """A .csv file triggers 1.5 multiplier."""
        report = BucketReport(
            bucket_name="test",
            findings=[
                _make_finding("test", CheckCategory.ENCRYPTION, Severity.HIGH, 7.0),
            ],
            object_findings=[
                _make_object_finding("test", "exports/data.csv"),
            ],
        )
        engine.score_report(report)
        # normalized = 10.5
        # multiplier = 1.5
        # final = 10.5 * 1.5 = 15.75 → 15.8
        assert report.risk_score == 15.8

    def test_low_sensitivity_image(self, engine: ScoringEngine) -> None:
        """A .jpg file triggers 1.0 multiplier."""
        report = BucketReport(
            bucket_name="test",
            findings=[
                _make_finding("test", CheckCategory.ENCRYPTION, Severity.HIGH, 7.0),
            ],
            object_findings=[
                _make_object_finding("test", "images/photo.jpg"),
            ],
        )
        engine.score_report(report)
        # normalized = 10.5
        # multiplier = 1.0
        # final = 10.5
        assert report.risk_score == 10.5

    def test_no_object_findings_uses_unknown_multiplier(self, engine: ScoringEngine) -> None:
        """No object findings → unknown (1.2) multiplier."""
        report = BucketReport(
            bucket_name="test",
            findings=[
                _make_finding("test", CheckCategory.ENCRYPTION, Severity.HIGH, 7.0),
            ],
        )
        engine.score_report(report)
        # normalized = 10.5
        # multiplier = 1.2
        # final = 10.5 * 1.2 = 12.6
        assert report.risk_score == 12.6

    def test_highest_sensitivity_wins(self, engine: ScoringEngine) -> None:
        """When objects span classifications, highest multiplier is used."""
        report = BucketReport(
            bucket_name="test",
            findings=[
                _make_finding("test", CheckCategory.ENCRYPTION, Severity.HIGH, 7.0),
            ],
            object_findings=[
                _make_object_finding("test", "images/photo.jpg"),
                _make_object_finding("test", "data/export.csv"),
                _make_object_finding("test", "keys/secret.key"),
            ],
        )
        engine.score_report(report)
        # multiplier = 2.0 (high from .key)
        assert report.risk_score == 21.0


class TestScoringEngineScanResult:
    """Test scoring across a full ScanResult."""

    def test_score_scan_result_scores_all_buckets(self, engine: ScoringEngine) -> None:
        """score_scan_result applies scoring to every bucket report."""
        from s3_sentinel.models.report import ScanResult

        result = ScanResult(
            account_id="123456789012",
            bucket_reports=[
                BucketReport(
                    bucket_name="bucket-a",
                    findings=[
                        _make_finding(
                            "bucket-a", CheckCategory.PUBLIC_ACCESS, Severity.CRITICAL, 10.0
                        ),
                    ],
                ),
                BucketReport(bucket_name="bucket-b"),
            ],
        )

        engine.score_scan_result(result)

        assert result.bucket_reports[0].risk_score > 0
        assert result.bucket_reports[1].risk_score == 0.0
        assert result.bucket_reports[1].severity == Severity.INFO


class TestScoreCapping:
    """Test that scores are properly capped at 100."""

    def test_score_capped_at_100(self, engine: ScoringEngine) -> None:
        """Even with high sensitivity multiplier, score cannot exceed 100."""
        report = BucketReport(
            bucket_name="worst-case",
            findings=[
                _make_finding("worst-case", CheckCategory.PUBLIC_ACCESS, Severity.CRITICAL, 10.0),
                _make_finding("worst-case", CheckCategory.BUCKET_POLICY, Severity.CRITICAL, 10.0),
                _make_finding("worst-case", CheckCategory.ACL, Severity.CRITICAL, 10.0),
                _make_finding("worst-case", CheckCategory.ENCRYPTION, Severity.CRITICAL, 10.0),
                _make_finding("worst-case", CheckCategory.VERSIONING, Severity.HIGH, 10.0),
                _make_finding("worst-case", CheckCategory.LOGGING, Severity.HIGH, 10.0),
                _make_finding("worst-case", CheckCategory.LIFECYCLE, Severity.HIGH, 10.0),
                _make_finding("worst-case", CheckCategory.OBJECT_EXPOSURE, Severity.HIGH, 10.0),
            ],
            object_findings=[
                _make_object_finding("worst-case", "secrets/root.pem"),
            ],
        )
        engine.score_report(report)
        assert report.risk_score == 100.0
        assert report.severity == Severity.CRITICAL


class TestCustomWeights:
    """Test that custom weight configurations work."""

    def test_custom_weights_change_score(self) -> None:
        """Different weights produce different scores for same findings."""
        # Config where encryption is weighted highest
        config = ScoringConfig(
            weights=ScoringWeights(
                public_access=0.05,
                bucket_policy=0.05,
                acl_exposure=0.05,
                encryption=0.60,
                versioning=0.05,
                logging=0.05,
                lifecycle=0.05,
                data_sensitivity=0.10,
            ),
            bands=ScoringBands(),
        )
        engine = ScoringEngine(config)

        report = BucketReport(
            bucket_name="test",
            findings=[
                _make_finding("test", CheckCategory.ENCRYPTION, Severity.CRITICAL, 10.0),
            ],
        )
        engine.score_report(report)

        # raw_weighted = 10 * 0.60 = 6.0
        # normalized = 60.0
        # multiplier = 1.2
        # final = 72.0
        assert report.risk_score == 72.0
        assert report.severity == Severity.HIGH
