"""AWS session factory with credential validation."""

from __future__ import annotations

import logging
from typing import TYPE_CHECKING

import boto3
from botocore.exceptions import BotoCoreError, ClientError, NoCredentialsError

from s3_sentinel.utils.exceptions import AWSSessionError

if TYPE_CHECKING:
    from mypy_boto3_s3 import S3Client

logger = logging.getLogger("s3_sentinel.aws")


def create_session(
    profile: str | None = None,
    region: str | None = None,
) -> boto3.Session:
    """Create a boto3 session with optional profile and region.

    Args:
        profile: AWS profile name from ~/.aws/credentials.
        region: AWS region override.

    Returns:
        Configured boto3 Session.

    Raises:
        AWSSessionError: If session creation fails.
    """
    try:
        session = boto3.Session(profile_name=profile, region_name=region)
    except BotoCoreError as e:
        msg = f"Failed to create AWS session: {e}"
        raise AWSSessionError(msg) from e

    logger.debug(
        "Session created (profile=%s, region=%s)",
        profile or "default",
        session.region_name or "not set",
    )
    return session


def validate_credentials(session: boto3.Session) -> str:
    """Validate that the session has working credentials.

    Calls STS GetCallerIdentity to confirm access.

    Args:
        session: The boto3 session to validate.

    Returns:
        The AWS account ID.

    Raises:
        AWSSessionError: If credentials are invalid or missing.
    """
    try:
        sts = session.client("sts")
        identity = sts.get_caller_identity()
        account_id: str = identity["Account"]
        logger.info(
            "Credentials validated — Account: %s, ARN: %s",
            account_id,
            identity["Arn"],
        )
        return account_id
    except NoCredentialsError as e:
        msg = "No AWS credentials found. Configure via env vars, profile, or instance role."
        raise AWSSessionError(msg) from e
    except (BotoCoreError, ClientError) as e:
        msg = f"Credential validation failed: {e}"
        raise AWSSessionError(msg) from e


def get_s3_client(session: boto3.Session) -> S3Client:
    """Get a typed S3 client from the session.

    Args:
        session: Authenticated boto3 session.

    Returns:
        S3 client instance.
    """
    client: S3Client = session.client("s3")
    return client
