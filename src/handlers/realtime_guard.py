"""Lambda handler for real-time CloudTrail security events delivered via SQS."""

from __future__ import annotations

import json
from typing import Any

import boto3

from src.common.config import AppConfig
from src.common.models import Finding, RemediationResult
from src.common.notifier import Notifier
from src.common.observability import logger, metrics, record_scan_metrics, tracer
from src.common.storage import AuditRepository
from src.handlers.daily_scanner import _invoke_remediator
from src.rules.secops.iam_hygiene import IamHygieneRule
from src.rules.secops.s3_encryption import S3DefaultEncryptionRule
from src.rules.secops.s3_public_access import S3PublicAccessRule
from src.rules.secops.sg_open_admin_ports import OpenAdminPortsRule

_SESSION = boto3.Session()


def extract_actor_arn(detail: dict[str, Any]) -> str:
    """Extract the calling identity ARN or principal identifier from CloudTrail detail."""
    identity = detail.get("userIdentity") or {}
    return str(
        identity.get("arn")
        or identity.get("principalId")
        or identity.get("userName")
        or identity.get("type")
        or "unknown"
    )


def _unwrap_eventbridge_detail(record_body: str) -> dict[str, Any]:
    """Parse an SQS message body wrapping an EventBridge CloudTrail event."""
    payload = json.loads(record_body)
    if "detail" in payload and isinstance(payload["detail"], dict):
        return payload["detail"]
    return payload


def process_cloudtrail_detail(
    detail: dict[str, Any],
    session: boto3.Session,
    config: AppConfig,
    audit_repo: AuditRepository | None = None,
    notifier: Notifier | None = None,
) -> list[dict[str, Any]]:
    """Inspect a single CloudTrail API event, audit findings, remediate, and alert."""
    event_name = str(detail.get("eventName", ""))
    region = str(detail.get("awsRegion") or config.regions[0])
    actor_arn = extract_actor_arn(detail)
    params = detail.get("requestParameters") or {}

    primary_region = config.regions[0]
    repo = audit_repo or AuditRepository(
        session=session,
        table_name=config.findings_table,
        region=primary_region,
        ttl_days=config.audit_ttl_days,
    )
    active_notifier = notifier or Notifier(session=session, config=config)

    findings: list[Finding] = []
    rule_instance: Any = None

    if event_name == "AuthorizeSecurityGroupIngress":
        group_id = params.get("groupId")
        if group_id:
            rule_instance = OpenAdminPortsRule()
            findings = rule_instance.scan_security_group(
                session=session,
                region=region,
                group_id=str(group_id),
                actor_arn=actor_arn,
            )
    elif event_name in {"PutBucketPublicAccessBlock", "DeleteBucketPublicAccessBlock"}:
        bucket_name = params.get("bucketName")
        if bucket_name:
            rule_instance = S3PublicAccessRule()
            findings = rule_instance.scan_bucket(
                session=session,
                region=region,
                bucket_name=str(bucket_name),
                actor_arn=actor_arn,
            )
    elif event_name == "DeleteBucketEncryption":
        bucket_name = params.get("bucketName")
        if bucket_name:
            rule_instance = S3DefaultEncryptionRule()
            findings = rule_instance.scan_bucket(
                session=session,
                region=region,
                bucket_name=str(bucket_name),
                actor_arn=actor_arn,
            )
    elif event_name == "CreateAccessKey":
        username = params.get("userName")
        if username:
            rule_instance = IamHygieneRule(max_key_age_days=config.iam_key_max_age_days)
            findings = rule_instance.scan_user(
                session=session,
                region=region,
                username=str(username),
                actor_arn=actor_arn,
            )
    else:
        logger.info("Ignoring unsupported CloudTrail event", extra={"event_name": event_name})
        return []

    outcomes: list[dict[str, Any]] = []
    for finding in findings:
        repo.record_finding(finding)
        result: RemediationResult | None = None

        if (
            rule_instance is not None
            and rule_instance.supports_remediation
            and rule_instance.rule_id in config.remediation_allowlist
        ):
            if config.remediator_function_name:
                result = _invoke_remediator(
                    session=session,
                    function_name=config.remediator_function_name,
                    region=primary_region,
                    finding=finding,
                )
            else:
                result = rule_instance.remediate(
                    session=session,
                    finding=finding,
                    dry_run=True,
                    allowlist=config.remediation_allowlist,
                )

        active_notifier.send_realtime_alert(finding=finding, result=result)
        outcomes.append(
            {
                "finding": finding.to_dict(),
                "remediation": result.to_dict() if result else None,
            }
        )

    if findings:
        record_scan_metrics(len(findings), 0.0)

    return outcomes


def handle_sqs_batch(
    event: dict[str, Any],
    session: boto3.Session,
    config: AppConfig,
    audit_repo: AuditRepository | None = None,
    notifier: Notifier | None = None,
) -> dict[str, Any]:
    """Process an SQS batch with partial-batch failure reporting for DLQ resilience."""
    batch_item_failures: list[dict[str, str]] = []
    processed = 0

    for record in event.get("Records", []):
        message_id = str(record.get("messageId", "unknown"))
        try:
            detail = _unwrap_eventbridge_detail(record["body"])
            process_cloudtrail_detail(
                detail=detail,
                session=session,
                config=config,
                audit_repo=audit_repo,
                notifier=notifier,
            )
            processed += 1
        except Exception as exc:  # noqa: BLE001
            logger.exception(
                "Failed to process SQS CloudTrail record",
                extra={"message_id": message_id, "error": str(exc)},
            )
            batch_item_failures.append({"itemIdentifier": message_id})

    return {
        "batchItemFailures": batch_item_failures,
        "processedCount": processed,
        "failedCount": len(batch_item_failures),
    }


@logger.inject_lambda_context(log_event=True)
@tracer.capture_lambda_handler
@metrics.log_metrics(capture_cold_start_metric=True)
def lambda_handler(event: dict[str, Any], context: Any) -> dict[str, Any]:
    """AWS Lambda entrypoint triggered by the CloudShield SQS event queue."""
    config = AppConfig.from_env()
    return handle_sqs_batch(event=event, session=_SESSION, config=config)
