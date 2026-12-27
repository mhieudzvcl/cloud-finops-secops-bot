"""Unit tests for safety guardrails, remediator delegation, CLI edge cases, and scripts."""

from __future__ import annotations

import io
import json
import zipfile
from pathlib import Path
from unittest.mock import MagicMock, patch

import boto3
from botocore.exceptions import ClientError
from moto import mock_aws

from scripts.build_lambda import build_package
from scripts.test_chatops import send_test_message
from scripts.verify_live_demo import verify_live_state
from src.cli import format_findings_table, run_cli
from src.common.config import AppConfig
from src.common.models import Finding, FindingStatus
from src.common.storage import AuditRepository, ReportStore
from src.handlers.daily_scanner import _invoke_remediator, run_daily_scan
from src.handlers.remediator import run_remediation
from src.rules.base import BaseRule
from src.rules.registry import RuleRegistry
from src.rules.secops.sg_open_admin_ports import OpenAdminPortsRule


class _FailingRule(BaseRule):
    rule_id = "TEST-FAIL"
    name = "Failing Test Rule"
    category = "SECOPS"
    severity = "HIGH"
    supports_remediation = True

    def scan(self, session: boto3.Session, region: str) -> list[Finding]:
        raise RuntimeError("Simulated AWS API outage")

    def _execute_remediation(self, session: boto3.Session, finding: Finding):
        raise ClientError(
            {"Error": {"Code": "AccessDenied", "Message": "Protected tag denied"}},
            "RevokeSecurityGroupIngress",
        )


def test_base_rule_guardrails_protected_exception_allowlist_and_error() -> None:
    rule = OpenAdminPortsRule()
    base_finding = Finding(
        rule_id="SEC-001",
        category="SECOPS",
        severity="CRITICAL",
        resource_id="sg-123",
        region="ap-southeast-1",
        description="Open SSH",
    )

    protected = Finding(**{**base_finding.to_dict(), "tags": {"finops:protected": "true"}})
    assert rule.is_exempt(protected) is True
    assert rule.remediate(boto3.Session(), protected, dry_run=False).status == "EXEMPTED"

    ticket_exempt = Finding(
        **{**base_finding.to_dict(), "tags": {"secops:approved-exception": "SEC-402"}}
    )
    assert rule.is_exempt(ticket_exempt) is True
    assert rule.remediate(boto3.Session(), ticket_exempt, dry_run=False).status == "EXEMPTED"

    # Not in allowlist -> SKIPPED
    res_not_allowed = rule.remediate(
        boto3.Session(), base_finding, dry_run=False, allowlist={"FIN-002"}
    )
    assert res_not_allowed.status == FindingStatus.SKIPPED.value

    # Remediation ClientError -> FAILED cleanly
    failing = _FailingRule()
    res_fail = failing.remediate(
        boto3.Session(),
        Finding(
            rule_id="TEST-FAIL",
            category="SECOPS",
            severity="HIGH",
            resource_id="sg-999",
            region="ap-southeast-1",
            description="test",
        ),
        dry_run=False,
        allowlist={"TEST-FAIL"},
    )
    assert res_fail.status == FindingStatus.FAILED.value
    assert "AccessDenied" in res_fail.message


def test_invoke_remediator_and_daily_scanner_delegation() -> None:
    finding = Finding(
        rule_id="SEC-001",
        category="SECOPS",
        severity="CRITICAL",
        resource_id="sg-abc",
        region="ap-southeast-1",
        description="Open SSH",
    )
    mock_session = MagicMock()
    mock_lambda = MagicMock()
    mock_session.client.return_value = mock_lambda

    # 1. Valid remediator response
    payload = json.dumps(
        {
            "results": [
                {
                    "rule_id": "SEC-001",
                    "resource_id": "sg-abc",
                    "region": "ap-southeast-1",
                    "status": "REMEDIATED",
                    "message": "Revoked port 22",
                    "action_taken": "revoke_security_group_ingress:sg-abc",
                }
            ]
        }
    ).encode("utf-8")
    mock_lambda.invoke.return_value = {"Payload": io.BytesIO(payload)}

    res = _invoke_remediator(mock_session, "cloudshield-remediator-dev", "ap-southeast-1", finding)
    assert res.status == "REMEDIATED"
    assert res.action_taken == "revoke_security_group_ingress:sg-abc"

    # 2. Empty remediator response returns FAILED
    mock_lambda.invoke.return_value = {"Payload": io.BytesIO(b"{}")}
    empty_res = _invoke_remediator(
        mock_session, "cloudshield-remediator-dev", "ap-southeast-1", finding
    )
    assert empty_res.status == "FAILED"


@mock_aws
def test_daily_scanner_survives_rule_exception_and_batch_remediator(
    aws_session: boto3.Session,
    findings_table: str,
) -> None:
    ec2 = aws_session.client("ec2", region_name="ap-southeast-1")
    alloc_id = ec2.allocate_address(Domain="vpc")["AllocationId"]

    config = AppConfig(
        environment="dev",
        regions=("ap-southeast-1",),
        dry_run=True,
        findings_table=findings_table,
    )
    registry = RuleRegistry(rules=[_FailingRule()])
    out = run_daily_scan(session=aws_session, config=config, registry=registry)
    assert out["summary"]["total_findings"] == 0

    # Batch remediation with notify=True and global dry_run=True cannot be bypassed
    batch_res = run_remediation(
        event={
            "findings": [
                {
                    "rule_id": "FIN-002",
                    "category": "FINOPS",
                    "severity": "LOW",
                    "resource_id": alloc_id,
                    "region": "ap-southeast-1",
                    "description": "Unused EIP",
                    "metadata": {"allocation_id": alloc_id},
                }
            ],
            "dry_run": False,
            "notify": True,
        },
        session=aws_session,
        config=config,
    )
    assert batch_res["dry_run"] is True
    assert batch_res["results"][0]["status"] == "DRY_RUN"


@mock_aws
def test_cli_empty_and_category_filter(aws_session: boto3.Session) -> None:
    assert "No FinOps waste" in format_findings_table([])
    assert (
        run_cli(["--dry-run", "--regions", "ap-southeast-1", "--category", "FINOPS"], aws_session)
        == 0
    )


def test_build_lambda_package_without_deps(tmp_path: Path) -> None:
    zip_out = tmp_path / "lambda-test.zip"
    built = build_package(zip_out, include_deps=False)
    assert built.exists()
    with zipfile.ZipFile(built, "r") as zf:
        names = set(zf.namelist())
        assert "src/handlers/daily_scanner.py" in names
        assert "src/handlers/realtime_guard.py" in names
        assert "src/handlers/remediator.py" in names
        assert "src/rules/registry.py" in names


@mock_aws
def test_chatops_and_live_demo_verification_scripts(
    aws_session: boto3.Session,
    findings_table: str,
    reports_bucket: str,
) -> None:
    ssm = aws_session.client("ssm", region_name="ap-southeast-1")
    ssm.put_parameter(Name="/cloudshield/dev/telegram_bot_token", Value="tok", Type="SecureString")
    ssm.put_parameter(Name="/cloudshield/dev/telegram_chat_id", Value="999", Type="SecureString")
    ssm.put_parameter(
        Name="/cloudshield/dev/slack_webhook_url",
        Value="https://hooks.slack.com/services/T00/B00/XXX",
        Type="SecureString",
    )

    mock_resp = MagicMock()
    mock_resp.raise_for_status.return_value = None
    with patch("scripts.test_chatops.requests.post", return_value=mock_resp):
        delivery = send_test_message(
            env="dev", region="ap-southeast-1", use_ssm=True, session=aws_session
        )
        assert delivery == {"telegram": True, "slack": True}

    ec2 = aws_session.client("ec2", region_name="ap-southeast-1")
    vpc_id = ec2.create_vpc(CidrBlock="10.0.0.0/16")["Vpc"]["VpcId"]
    sg_id = ec2.create_security_group(GroupName="clean-sg", Description="Clean", VpcId=vpc_id)[
        "GroupId"
    ]

    repo = AuditRepository(aws_session, findings_table, "ap-southeast-1")
    finding = Finding(
        rule_id="SEC-001",
        category="SECOPS",
        severity="CRITICAL",
        resource_id=sg_id,
        region="ap-southeast-1",
        description="Revoked SSH",
    )
    repo.record_finding(finding)
    ReportStore(aws_session, reports_bucket, "ap-southeast-1").save_daily_report([finding], [])

    live = verify_live_state(
        region="ap-southeast-1",
        security_group_id=sg_id,
        findings_table=findings_table,
        reports_bucket=reports_bucket,
        session=aws_session,
    )
    assert live["security_group_open_ssh"] is False
    assert live["sec001_audit_records"] == 1
    assert len(live["recent_s3_reports"]) == 2
