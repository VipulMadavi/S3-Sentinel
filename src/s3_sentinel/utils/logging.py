"""Logging configuration for S3 Sentinel."""

import logging
import os
import sys


def setup_logging(level: str | None = None) -> logging.Logger:
    """Configure and return the root logger for S3 Sentinel.

    Args:
        level: Log level override. Defaults to S3_SENTINEL_LOG_LEVEL env var or INFO.

    Returns:
        Configured logger instance.
    """
    log_level = level if level is not None else os.getenv("S3_SENTINEL_LOG_LEVEL", "INFO")
    numeric_level: int = getattr(logging, log_level.upper(), logging.INFO)

    logger = logging.getLogger("s3_sentinel")
    logger.setLevel(numeric_level)

    if not logger.handlers:
        handler = logging.StreamHandler(sys.stderr)
        handler.setLevel(numeric_level)
        formatter = logging.Formatter(
            fmt="%(asctime)s | %(levelname)-8s | %(name)s | %(message)s",
            datefmt="%Y-%m-%d %H:%M:%S",
        )
        handler.setFormatter(formatter)
        logger.addHandler(handler)

    return logger
