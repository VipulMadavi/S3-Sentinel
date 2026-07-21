"""TOML configuration loading with Pydantic validation."""

from __future__ import annotations

import tomllib
from pathlib import Path
from typing import Any

from pydantic import BaseModel, Field, field_validator

from s3_sentinel.utils.exceptions import ConfigError

# Default config path relative to project root
_DEFAULT_CONFIG_PATH = Path("config/settings.toml")


class ScannerConfig(BaseModel):
    """Scanner runtime parameters."""

    max_objects_per_bucket: int = Field(default=1000, ge=1)
    api_timeout: int = Field(default=30, ge=1)
    concurrency: int = Field(default=5, ge=1, le=50)


class ScoringWeights(BaseModel):
    """Risk scoring weight distribution."""

    public_access: float = 0.30
    bucket_policy: float = 0.20
    acl_exposure: float = 0.15
    encryption: float = 0.15
    versioning: float = 0.05
    logging: float = 0.05
    lifecycle: float = 0.05
    data_sensitivity: float = 0.05

    @field_validator("*", mode="before")
    @classmethod
    def _must_be_positive(cls, v: Any) -> Any:
        if isinstance(v, (int, float)) and v < 0:
            msg = "Scoring weights must be non-negative"
            raise ValueError(msg)
        return v


class ScoringBands(BaseModel):
    """Severity band thresholds (score 0-100)."""

    critical: int = Field(default=80, ge=0, le=100)
    high: int = Field(default=60, ge=0, le=100)
    medium: int = Field(default=40, ge=0, le=100)
    low: int = Field(default=20, ge=0, le=100)


class ScoringConfig(BaseModel):
    """Scoring engine configuration."""

    weights: ScoringWeights = Field(default_factory=ScoringWeights)
    bands: ScoringBands = Field(default_factory=ScoringBands)


class SensitivityConfig(BaseModel):
    """Data sensitivity detection patterns."""

    sensitive_extensions: list[str] = Field(default_factory=list)
    sensitive_patterns: list[str] = Field(default_factory=list)


class ReportConfig(BaseModel):
    """Report output configuration."""

    output_dir: str = "./reports"
    timestamp_reports: bool = True


class AppConfig(BaseModel):
    """Top-level application configuration."""

    scanner: ScannerConfig = Field(default_factory=ScannerConfig)
    scoring: ScoringConfig = Field(default_factory=ScoringConfig)
    sensitivity: SensitivityConfig = Field(default_factory=SensitivityConfig)
    report: ReportConfig = Field(default_factory=ReportConfig)


def load_config(path: Path | None = None) -> AppConfig:
    """Load and validate configuration from a TOML file.

    Args:
        path: Path to the TOML config file. Defaults to config/settings.toml.

    Returns:
        Validated AppConfig instance.

    Raises:
        ConfigError: If the file cannot be read or validation fails.
    """
    config_path = path or _DEFAULT_CONFIG_PATH

    if not config_path.exists():
        msg = f"Configuration file not found: {config_path}"
        raise ConfigError(msg)

    try:
        with config_path.open("rb") as f:
            raw: dict[str, Any] = tomllib.load(f)
    except tomllib.TOMLDecodeError as e:
        msg = f"Invalid TOML in {config_path}: {e}"
        raise ConfigError(msg) from e

    try:
        return AppConfig.model_validate(raw)
    except Exception as e:
        msg = f"Configuration validation failed: {e}"
        raise ConfigError(msg) from e
