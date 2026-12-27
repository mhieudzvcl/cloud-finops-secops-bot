"""Unit tests for handlers, storage, notifier, SSM cache, registry, and local CLI."""

from __future__ import annotations

import json
from pathlib import Path
from unittest.mock import MagicMock, patch

import boto3
from moto import mock_aws

from src.cli import run_cli
from src.common.config import AppConfig, SSMParameterCache
from src.common.models import Finding, FindingStatus, RemediationResult
from src.common.notifier import (
    Notifier,
    format_daily_slack_blocks,
    format_daily_telegram_html,
    format_realtime_slack_blocks,
    format_realtime_telegram_html,
)
from src.common.storage import AuditRepository, ReportStore
from src.handlers.daily_scanner import run_daily_scan
from src.handlers.realtime_guard import handle_sqs_batch
from src.handlers.remediator import run_remediation
from src.rules.registry import build_default_registry


@mock_aws
def test_storage_audit_repo_and_s3_reports(
    aws_session: boto3.Session,
    findings_table: str,
    reports_bucket: str,
) -> None:
    repo = AuditRepository(aws_session, findings_table, "ap-southeast-1", ttl_days=90)
    store = ReportStore(aws_session, reports_bucket, "ap-southeast-1")

    finding = Finding(
        rule_id="FIN-002",
        category="FINOPS",
        severity="LOW",
        resource_id="eipalloc-12345",
        region="ap-southeast-1",
        description="Unused Elastic IP",
        estimated_monthly_savings_usd=3.60,
        actor_arn="arn:aws:iam::123456789012:user/dev",
    )
    rem = RemediationResult(
        rule_id="FIN-002",
        resource_id="eipalloc-12345",
        region="ap-southeast-1",
        status=FindingStatus.DRY_RUN.value,
        message="Dry-run release",
    )

    repo.record_finding(finding)
    repo.record_remediation(finding, rem)
    repo.record_run_summary(
        "2026-12-27",
        {
            "total_findings": 1,
            "finops_findings": 1,
            "secops_findings": 0,
            "remediated_count": 0,
            "estimated_monthly_savings_usd": 3.60,
            "regions": ["ap-southeast-1"],
            "dry_run": True,
        },
    )

    table = aws_session.resource("dynamodb", region_name="ap-southeast-1").Table(findings_table)
    items = table.scan()["Items"]
    assert len(items) >= 2
    assert any(i["pk"] == "RUN#2026-12-27" for i in items)

    uris = store.save_daily_report([finding], [rem], run_date="2026-12-27")
    assert uris["json_uri"].startswith(f"s3://{reports_bucket}/reports/2026/12/27/")
    assert uris["csv_uri"].endswith(".csv")


@mock_aws
def test_notifier_ssm_cache_sns_telegram_and_slack(aws_session: boto3.Session) -> None:
    ssm = aws_session.client("ssm", region_name="ap-southeast-1")
    ssm.put_parameter(
        Name="/cloudshield/dev/telegram_bot_token", Value="fake-token", Type="SecureString"
    )
    ssm.put_parameter(Name="/cloudshield/dev/telegram_chat_id", Value="123456", Type="SecureString")
    ssm.put_parameter(
        Name="/cloudshield/dev/slack_webhook_url",
        Value="https://hooks.slack.com/services/T00/B00/XXXX",
        Type="SecureString",
    )
    sns = aws_session.client("sns", region_name="ap-southeast-1")
    topic_arn = sns.create_topic(Name="cloudshield-alerts")["TopicArn"]

    cache = SSMParameterCache(aws_session, "ap-southeast-1")
    assert cache.get("/cloudshield/dev/telegram_bot_token") == "fake-token"
    assert cache.get("/cloudshield/dev/telegram_bot_token") == "fake-token"  # cache hit
    assert cache.get("/cloudshield/dev/missing") is None

    config = AppConfig(sns_topic_arn=topic_arn)
    notifier = Notifier(aws_session, config, ssm_cache=cache)
    finding = Finding(
        rule_id="SEC-001",
        category="SECOPS",
        severity="CRITICAL",
        resource_id="sg-abc123",
        region="ap-southeast-1",
        description="Open SSH 22",
        actor_arn="arn:aws:iam::123456789012:user/bob",
    )
    res = RemediationResult(
        rule_id="SEC-001",
        resource_id="sg-abc123",
        region="ap-southeast-1",
        status="REMEDIATED",
        message="Revoked port 22",
    )

    assert "CloudShield Daily Report" in format_daily_telegram_html(
        [finding], [res], ("ap-southeast-1",), "2026-12-27"
    )
    assert "REMEDIATED" in format_realtime_telegram_html(finding, res)
    assert "blocks" in format_daily_slack_blocks(
        [finding], [res], ("ap-southeast-1",), "2026-12-27"
    )
    assert "blocks" in format_realtime_slack_blocks(finding, res)

    mock_resp = MagicMock()
    mock_resp.raise_for_status.return_value = None
    with patch("src.common.notifier.requests.post", return_value=mock_resp) as post_mock:
        delivery = notifier.send_daily_digest([finding], [res], "2026-12-27")
        assert delivery == {"sns": True, "telegram": True, "slack": True}
        assert post_mock.call_count == 2

        rt_delivery = notifier.send_realtime_alert(finding, res)
        assert rt_delivery == {"sns": True, "telegram": True, "slack": True}


@mock_aws
def test_daily_scanner_remediator_and_realtime_guard_end_to_end(
    aws_session: boto3.Session,
    findings_table: str,
    reports_bucket: str,
) -> None:
    ec2 = aws_session.client("ec2", region_name="ap-southeast-1")
    vpc_id = ec2.create_vpc(CidrBlock="10.0.0.0/16")["Vpc"]["VpcId"]
    sg_id = ec2.create_security_group(
        GroupName="demo-open-ssh", Description="Demo open SSH", VpcId=vpc_id
    )["GroupId"]
    ec2.authorize_security_group_ingress(
        GroupId=sg_id,
        IpPermissions=[
            {
                "IpProtocol": "tcp",
                "FromPort": 22,
                "ToPort": 22,
                "IpRanges": [{"CidrIp": "0.0.0.0/0"}],
            }
        ],
    )
    ec2.allocate_address(Domain="vpc")

    config = AppConfig(
        environment="dev",
        regions=("ap-southeast-1",),
        dry_run=True,
        findings_table=findings_table,
        reports_bucket=reports_bucket,
    )

    # 1. Daily scanner runs read-only and saves DynamoDB + S3 reports
    scan_output = run_daily_scan(session=aws_session, config=config)
    assert scan_output["summary"]["total_findings"] >= 2
    assert scan_output["report_uris"]["json_uri"].startswith(f"s3://{reports_bucket}/")

    # 2. Real-time guard handles SQS CloudTrail AuthorizeSecurityGroupIngress + malformed record
    sqs_event = {
        "Records": [
            {
                "messageId": "msg-1",
                "body": json.dumps(
                    {
                        "detail": {
                            "eventName": "AuthorizeSecurityGroupIngress",
                            "awsRegion": "ap-southeast-1",
                            "userIdentity": {"arn": "arn:aws:iam::123456789012:user/intern"},
                            "requestParameters": {"groupId": sg_id},
                        }
                    }
                ),
            },
            {"messageId": "msg-bad", "body": "{invalid-json"},
        ]
    }
    sqs_result = handle_sqs_batch(event=sqs_event, session=aws_session, config=config)
    assert sqs_result["processedCount"] == 1
    assert sqs_result["batchItemFailures"] == [{"itemIdentifier": "msg-bad"}]

    # 3. Remediator handler enforces DRY_RUN=false active remediation on SG finding
    sg_finding = next(f for f in scan_output["findings"] if f["rule_id"] == "SEC-001")
    active_config = AppConfig(
        environment="prod",
        regions=("ap-southeast-1",),
        dry_run=False,
        findings_table=findings_table,
    )
    rem_output = run_remediation(
        event={"finding": sg_finding, "notify": False},
        session=aws_session,
        config=active_config,
    )
    assert rem_output["count"] == 1
    assert rem_output["results"][0]["status"] == "REMEDIATED"

    # Unknown rule ID returns FAILED cleanly
    bad_rem = run_remediation(
        event={
            "rule_id": "UNKNOWN-999",
            "category": "SECOPS",
            "severity": "LOW",
            "resource_id": "res-1",
            "region": "ap-southeast-1",
            "description": "test",
        },
        session=aws_session,
        config=active_config,
    )
    assert bad_rem["results"][0]["status"] == "FAILED"


@mock_aws
def test_registry_and_cli_execution(
    aws_session: boto3.Session,
    tmp_path: Path,
    capsys: object,
) -> None:
    registry = build_default_registry()
    assert len(registry.all()) == 10
    assert len(registry.filter(category="FINOPS")) == 5
    assert len(registry.filter(category="SECOPS")) == 5

    ec2 = aws_session.client("ec2", region_name="ap-southeast-1")
    ec2.allocate_address(Domain="vpc")

    out_file = tmp_path / "cli-report.json"
    exit_code = run_cli(
        argv=[
            "--dry-run",
            "--regions",
            "ap-southeast-1",
            "--rules",
            "FIN-002",
            "--format",
            "json",
            "--output",
            str(out_file),
        ],
        session=aws_session,
    )
    assert exit_code == 0
    saved = json.loads(out_file.read_text(encoding="utf-8"))
    assert saved["total_findings"] == 1
    assert saved["estimated_monthly_savings_usd"] == 3.6

    # Table output mode
    exit_code_table = run_cli(
        argv=[
            "--dry-run",
            "--regions",
            "ap-southeast-1",
            "--rules",
            "FIN-002",
            "--format",
            "table",
        ],
        session=aws_session,
    )
    assert exit_code_table == 0


@mock_aws
def test_realtime_guard_s3_iam_and_config_from_env(
    aws_session: boto3.Session,
    findings_table: str,
    monkeypatch: object,
) -> None:
    s3 = aws_session.client("s3", region_name="ap-southeast-1")
    bucket = "cloudshield-rt-bucket"
    s3.create_bucket(
        Bucket=bucket,
        CreateBucketConfiguration={"LocationConstraint": "ap-southeast-1"},
    )
    s3.put_public_access_block(
        Bucket=bucket,
        PublicAccessBlockConfiguration={
            "BlockPublicAcls": False,
            "IgnorePublicAcls": True,
            "BlockPublicPolicy": True,
            "RestrictPublicBuckets": True,
        },
    )
    s3.delete_bucket_encryption(Bucket=bucket)

    iam = aws_session.client("iam", region_name="ap-southeast-1")
    iam.create_user(UserName="realtime-user")
    iam.create_access_key(UserName="realtime-user")

    config = AppConfig(
        environment="dev",
        regions=("ap-southeast-1",),
        dry_run=True,
        findings_table=findings_table,
    )

    sqs_event = {
        "Records": [
            {
                "messageId": "m-s3-pab",
                "body": json.dumps(
                    {
                        "detail": {
                            "eventName": "PutBucketPublicAccessBlock",
                            "awsRegion": "ap-southeast-1",
                            "userIdentity": {"arn": "arn:aws:iam::123456789012:user/ops"},
                            "requestParameters": {"bucketName": bucket},
                        }
                    }
                ),
            },
            {
                "messageId": "m-s3-enc",
                "body": json.dumps(
                    {
                        "detail": {
                            "eventName": "DeleteBucketEncryption",
                            "awsRegion": "ap-southeast-1",
                            "userIdentity": {"arn": "arn:aws:iam::123456789012:user/ops"},
                            "requestParameters": {"bucketName": bucket},
                        }
                    }
                ),
            },
            {
                "messageId": "m-iam-key",
                "body": json.dumps(
                    {
                        "detail": {
                            "eventName": "CreateAccessKey",
                            "awsRegion": "ap-southeast-1",
                            "userIdentity": {"arn": "arn:aws:iam::123456789012:user/ops"},
                            "requestParameters": {"userName": "realtime-user"},
                        }
                    }
                ),
            },
            {
                "messageId": "m-other",
                "body": json.dumps(
                    {
                        "detail": {
                            "eventName": "DescribeInstances",
                            "awsRegion": "ap-southeast-1",
                            "userIdentity": {"type": "AssumedRole"},
                            "requestParameters": {},
                        }
                    }
                ),
            },
        ]
    }
    res = handle_sqs_batch(event=sqs_event, session=aws_session, config=config)
    assert res["processedCount"] == 4
    assert res["batchItemFailures"] == []

    env_cfg = AppConfig.from_env()
    assert env_cfg.dry_run is True
    assert "SEC-001" in env_cfg.remediation_allowlist
