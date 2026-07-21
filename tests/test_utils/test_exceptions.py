"""Tests for the exception hierarchy."""

import pytest

from s3_sentinel.utils.exceptions import (
    AWSSessionError,
    ConfigError,
    ReportError,
    S3SentinelError,
    ScannerError,
)


class TestExceptionHierarchy:
    """All custom exceptions derive from S3SentinelError."""

    def test_base_exception(self) -> None:
        err = S3SentinelError("test")
        assert str(err) == "test"
        assert isinstance(err, Exception)

    def test_config_error_inherits(self) -> None:
        err = ConfigError("bad config")
        assert isinstance(err, S3SentinelError)

    def test_aws_session_error_inherits(self) -> None:
        err = AWSSessionError("no creds")
        assert isinstance(err, S3SentinelError)

    def test_scanner_error_format(self) -> None:
        err = ScannerError("encryption", "missing key")
        assert err.scanner_name == "encryption"
        assert "[encryption] missing key" in str(err)
        assert isinstance(err, S3SentinelError)

    def test_report_error_inherits(self) -> None:
        err = ReportError("write failed")
        assert isinstance(err, S3SentinelError)

    @pytest.mark.parametrize(
        "exc_class",
        [ConfigError, AWSSessionError, ScannerError, ReportError],
    )
    def test_catchable_by_base(self, exc_class: type[S3SentinelError]) -> None:
        """All specific exceptions are catchable via the base class."""
        err = (
            exc_class("test", "msg")  # type: ignore[call-arg]
            if exc_class is ScannerError
            else exc_class("msg")
        )
        with pytest.raises(S3SentinelError):
            raise err
