"""Unit tests for SEC-002, SEC-003, SEC-004, and SEC-005 SecOps rules."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

import boto3
from moto import mock_aws

from src.common.models import FindingStatus
from src.rules.secops.iam_hygiene import IamHygieneRule
from src.rules.secops.rds_public import RdsPublicAccessRule
from src.rules.secops.s3_encryption import S3DefaultEncryptionRule
from src.rules.secops.s3_public_access import S3PublicAccessRule


@mock_aws
def test_sec002_s3_public_access_detection_and_remediation() -> None:
    session = boto3.Session(region_name="ap-southeast-1")
    s3 = session.client("s3")
    bucket = "cloudshield-open-bucket"
    s3.create_bucket(
        Bucket=bucket,
        CreateBucketConfiguration={"LocationConstraint": "ap-southeast-1"},
    )
    s3.put_public_access_block(
        Bucket=bucket,
        PublicAccessBlockConfiguration={
            "BlockPublicAcls": True,
            "IgnorePublicAcls": False,
            "BlockPublicPolicy": False,
            "RestrictPublicBuckets": True,
        },
    )

    rule = S3PublicAccessRule()
    findings = rule.scan(session, "ap-southeast-1")
    assert len(findings) == 1
    assert findings[0].resource_id == bucket
    assert set(findings[0].metadata["disabled_flags"]) == {
        "IgnorePublicAcls",
        "BlockPublicPolicy",
    }

    assert rule.remediate(session, findings[0], dry_run=True).status == "DRY_RUN"
    assert rule.remediate(session, findings[0], dry_run=False).status == "REMEDIATED"
    assert rule.scan(session, "ap-southeast-1") == []


@mock_aws
def test_sec003_s3_encryption_detection_and_remediation() -> None:
    session = boto3.Session(region_name="ap-southeast-1")
    s3 = session.client("s3")
    bucket = "cloudshield-unencrypted-bucket"
    s3.create_bucket(
        Bucket=bucket,
        CreateBucketConfiguration={"LocationConstraint": "ap-southeast-1"},
    )
    # Moto 5 enables default AES256 on new buckets; explicitly delete encryption to test detection
    s3.delete_bucket_encryption(Bucket=bucket)

    rule = S3DefaultEncryptionRule()
    findings = rule.scan(session, "ap-southeast-1")
    assert len(findings) == 1
    assert findings[0].resource_id == bucket

    assert rule.remediate(session, findings[0], dry_run=True).status == "DRY_RUN"
    res = rule.remediate(session, findings[0], dry_run=False)
    assert res.status == FindingStatus.REMEDIATED.value
    assert rule.scan(session, "ap-southeast-1") == []


@mock_aws
def test_sec004_iam_hygiene_detects_missing_mfa_and_stale_keys() -> None:
    session = boto3.Session(region_name="ap-southeast-1")
    iam = session.client("iam")

    iam.create_user(UserName="alice")
    key_id = iam.create_access_key(UserName="alice")["AccessKey"]["AccessKeyId"]

    rule = IamHygieneRule(max_key_age_days=90)
    future_now = datetime.now(UTC) + timedelta(days=120)
    findings = rule.scan(session, "ap-southeast-1", now=future_now)

    ids = {f.resource_id for f in findings}
    assert "alice:mfa" in ids
    assert f"alice:{key_id}" in ids
    assert all(f.severity == "HIGH" for f in findings)
    assert rule.remediate(session, findings[0], dry_run=False).status == "SKIPPED"


@mock_aws
def test_sec005_rds_public_instance_detection() -> None:
    session = boto3.Session(region_name="ap-southeast-1")
    rds = session.client("rds")

    rds.create_db_instance(
        DBInstanceIdentifier="public-db",
        DBInstanceClass="db.t3.micro",
        Engine="postgres",
        PubliclyAccessible=True,
    )
    rds.create_db_instance(
        DBInstanceIdentifier="private-db",
        DBInstanceClass="db.t3.micro",
        Engine="postgres",
        PubliclyAccessible=False,
    )

    rule = RdsPublicAccessRule()
    findings = rule.scan(session, "ap-southeast-1")
    assert len(findings) == 1
    assert findings[0].resource_id == "public-db"
    assert findings[0].severity == "CRITICAL"
    assert rule.remediate(session, findings[0], dry_run=False).status == "SKIPPED"
