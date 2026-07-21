"""Custom exception hierarchy for S3 Sentinel."""


class S3SentinelError(Exception):
    """Base exception for all S3 Sentinel errors."""


class ConfigError(S3SentinelError):
    """Raised when configuration loading or validation fails."""


class AWSSessionError(S3SentinelError):
    """Raised when AWS session creation or credential validation fails."""


class ScannerError(S3SentinelError):
    """Raised when a scanner encounters an unrecoverable error."""

    def __init__(self, scanner_name: str, message: str) -> None:
        self.scanner_name = scanner_name
        super().__init__(f"[{scanner_name}] {message}")


class ReportError(S3SentinelError):
    """Raised when report generation fails."""
