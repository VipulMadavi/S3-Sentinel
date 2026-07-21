"""Shared utilities — AWS session, logging, config, helpers."""

from s3_sentinel.utils.aws_session import create_session, get_s3_client, validate_credentials
from s3_sentinel.utils.config_loader import AppConfig, load_config
from s3_sentinel.utils.exceptions import (
    AWSSessionError,
    ConfigError,
    ReportError,
    S3SentinelError,
    ScannerError,
)
from s3_sentinel.utils.logging import setup_logging

__all__ = [
    "AWSSessionError",
    "AppConfig",
    "ConfigError",
    "ReportError",
    "S3SentinelError",
    "ScannerError",
    "create_session",
    "get_s3_client",
    "load_config",
    "setup_logging",
    "validate_credentials",
]
