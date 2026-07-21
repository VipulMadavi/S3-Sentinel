"""Tests for configuration loading and validation."""

from pathlib import Path

import pytest

from s3_sentinel.utils.config_loader import (
    AppConfig,
    ScannerConfig,
    ScoringWeights,
    load_config,
)
from s3_sentinel.utils.exceptions import ConfigError


class TestLoadConfig:
    """Tests for the load_config function."""

    def test_loads_default_config(self) -> None:
        """Should load config/settings.toml from project root."""
        cfg = load_config(Path("config/settings.toml"))
        assert cfg.scanner.concurrency == 5
        assert cfg.scanner.max_objects_per_bucket == 1000
        assert cfg.scoring.weights.public_access == 0.30
        assert cfg.scoring.bands.critical == 80
        assert len(cfg.sensitivity.sensitive_extensions) > 0

    def test_missing_file_raises(self, tmp_path: Path) -> None:
        """Should raise ConfigError for a nonexistent file."""
        with pytest.raises(ConfigError, match="not found"):
            load_config(tmp_path / "nope.toml")

    def test_invalid_toml_raises(self, tmp_path: Path) -> None:
        """Should raise ConfigError for malformed TOML."""
        bad = tmp_path / "bad.toml"
        bad.write_text("this is [not valid toml")
        with pytest.raises(ConfigError, match="Invalid TOML"):
            load_config(bad)

    def test_valid_minimal_toml(self, tmp_path: Path) -> None:
        """Should accept a minimal TOML with defaults."""
        minimal = tmp_path / "minimal.toml"
        minimal.write_text("[scanner]\nconcurrency = 3\n")
        cfg = load_config(minimal)
        assert cfg.scanner.concurrency == 3
        # Other fields get defaults
        assert cfg.scanner.api_timeout == 30


class TestScannerConfig:
    """Tests for ScannerConfig model validation."""

    def test_defaults(self) -> None:
        cfg = ScannerConfig()
        assert cfg.max_objects_per_bucket == 1000
        assert cfg.api_timeout == 30
        assert cfg.concurrency == 5

    def test_rejects_zero_concurrency(self) -> None:
        with pytest.raises(ValueError):
            ScannerConfig(concurrency=0)

    def test_rejects_excessive_concurrency(self) -> None:
        with pytest.raises(ValueError):
            ScannerConfig(concurrency=100)


class TestScoringWeights:
    """Tests for ScoringWeights validation."""

    def test_defaults_sum_to_one(self) -> None:
        w = ScoringWeights()
        total = (
            w.public_access
            + w.bucket_policy
            + w.acl_exposure
            + w.encryption
            + w.versioning
            + w.logging
            + w.lifecycle
            + w.data_sensitivity
        )
        assert abs(total - 1.0) < 1e-9

    def test_rejects_negative_weight(self) -> None:
        with pytest.raises(ValueError):
            ScoringWeights(public_access=-0.1)


class TestAppConfig:
    """Tests for the full AppConfig model."""

    def test_default_construction(self) -> None:
        cfg = AppConfig()
        assert cfg.report.output_dir == "./reports"
        assert cfg.report.timestamp_reports is True
