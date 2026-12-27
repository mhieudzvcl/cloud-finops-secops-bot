"""Shared pytest fixtures for moto-mocked AWS sessions and test environment isolation."""

from __future__ import annotations

import os
from collections.abc import Generator

import boto3
import pytest
from moto import mock_aws


@pytest.fixture(autouse=True)
def aws_credentials(monkeypatch: pytest.MonkeyPatch) -> None:
    """Ensure no real AWS credentials are ever used during unit tests."""
    monkeypatch.setenv("AWS_ACCESS_KEY_ID", "testing")
    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "testing")
    monkeypatch.setenv("AWS_SECURITY_TOKEN", "testing")
    monkeypatch.setenv("AWS_SESSION_TOKEN", "testing")
    monkeypatch.setenv("AWS_DEFAULT_REGION", "ap-southeast-1")
    monkeypatch.setenv("POWERTOOLS_METRICS_NAMESPACE", "CloudShield/Test")
    monkeypatch.setenv("POWERTOOLS_SERVICE_NAME", "cloudshield-test")
    monkeypatch.delenv("_X_AMZN_TRACE_ID", raising=False)


@pytest.fixture
def aws_session() -> Generator[boto3.Session, None, None]:
    """Provide an isolated moto-backed boto3 session."""
    with mock_aws():
        yield boto3.Session(region_name=os.environ["AWS_DEFAULT_REGION"])


@pytest.fixture
def findings_table(aws_session: boto3.Session) -> str:
    """Create a mocked DynamoDB single-table for findings and audit history."""
    table_name = "cloudshield-findings-test"
    ddb = aws_session.client("dynamodb", region_name="ap-southeast-1")
    ddb.create_table(
        TableName=table_name,
        KeySchema=[
            {"AttributeName": "pk", "KeyType": "HASH"},
            {"AttributeName": "sk", "KeyType": "RANGE"},
        ],
        AttributeDefinitions=[
            {"AttributeName": "pk", "AttributeType": "S"},
            {"AttributeName": "sk", "AttributeType": "S"},
        ],
        BillingMode="PAY_PER_REQUEST",
    )
    return table_name


@pytest.fixture
def reports_bucket(aws_session: boto3.Session) -> str:
    """Create a mocked S3 bucket for daily JSON/CSV reports."""
    bucket_name = "cloudshield-reports-test"
    s3 = aws_session.client("s3", region_name="ap-southeast-1")
    s3.create_bucket(
        Bucket=bucket_name,
        CreateBucketConfiguration={"LocationConstraint": "ap-southeast-1"},
    )
    return bucket_name
