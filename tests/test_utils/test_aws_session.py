"""Tests for AWS session management (mocked)."""

import pytest
from moto import mock_aws

from s3_sentinel.utils.aws_session import (
    create_session,
    get_s3_client,
    validate_credentials,
)
from s3_sentinel.utils.exceptions import AWSSessionError


@pytest.mark.integration
class TestCreateSession:
    """Tests for session creation."""

    def test_creates_default_session(self) -> None:
        session = create_session()
        assert session is not None

    def test_creates_session_with_region(self) -> None:
        session = create_session(region="us-west-2")
        assert session.region_name == "us-west-2"

    def test_invalid_profile_raises(self) -> None:
        with pytest.raises(AWSSessionError):
            create_session(profile="nonexistent_profile_xyz_123")


@pytest.mark.integration
class TestValidateCredentials:
    """Tests for credential validation using moto."""

    @mock_aws
    def test_valid_credentials(self) -> None:
        session = create_session(region="us-east-1")
        account_id = validate_credentials(session)
        # moto returns a fake account ID
        assert account_id is not None
        assert len(account_id) > 0

    def test_no_credentials_raises(self, monkeypatch: pytest.MonkeyPatch) -> None:
        """With no creds configured and no moto mock, should raise."""
        monkeypatch.delenv("AWS_ACCESS_KEY_ID", raising=False)
        monkeypatch.delenv("AWS_SECRET_ACCESS_KEY", raising=False)
        monkeypatch.delenv("AWS_SESSION_TOKEN", raising=False)
        monkeypatch.delenv("AWS_PROFILE", raising=False)
        monkeypatch.delenv("AWS_DEFAULT_PROFILE", raising=False)
        monkeypatch.setenv("AWS_CONFIG_FILE", "/nonexistent")
        monkeypatch.setenv("AWS_SHARED_CREDENTIALS_FILE", "/nonexistent")

        session = create_session(region="us-east-1")
        with pytest.raises(AWSSessionError):
            validate_credentials(session)


@pytest.mark.integration
class TestGetS3Client:
    """Tests for S3 client creation."""

    @mock_aws
    def test_returns_s3_client(self) -> None:
        session = create_session(region="us-east-1")
        client = get_s3_client(session)
        # Verify it can make an API call
        response = client.list_buckets()
        assert "Buckets" in response
