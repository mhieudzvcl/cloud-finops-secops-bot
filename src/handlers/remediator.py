"""Lambda handler for scoped, guardrail-protected auto-remediation."""

from __future__ import annotations

from typing import Any

import boto3

from src.common.config import AppConfig
from src.common.models import Finding, FindingStatus, RemediationResult
from src.common.notifier import Notifier
from src.common.observability import logger, metrics, record_remediation_metric, tracer
from src.common.storage import AuditRepository
from src.rules.registry import RuleRegistry, build_default_registry

_SESSION = boto3.Session()


def _extract_findings(event: dict[str, Any]) -> list[Finding]:
    if "findings" in event and isinstance(event["findings"], list):
        return [Finding.from_dict(item) for item in event["findings"]]
    if "finding" in event and isinstance(event["finding"], dict):
        return [Finding.from_dict(event["finding"])]
    if "rule_id" in event and "resource_id" in event:
        return [Finding.from_dict(event)]
    return []


def run_remediation(
    event: dict[str, Any],
    session: boto3.Session,
    config: AppConfig,
    registry: RuleRegistry | None = None,
    audit_repo: AuditRepository | None = None,
    notifier: Notifier | None = None,
) -> dict[str, Any]:
    """Execute remediation for one or more findings with all safety guardrails enforced."""
    active_registry = registry or build_default_registry(config)
    primary_region = config.regions[0]
    repo = audit_repo or AuditRepository(
        session=session,
        table_name=config.findings_table,
        region=primary_region,
        ttl_days=config.audit_ttl_days,
    )
    active_notifier = notifier or Notifier(session=session, config=config)

    # Event-level dry_run can only make execution stricter, never bypass global DRY_RUN=true
    effective_dry_run = config.dry_run or bool(event.get("dry_run", False))
    should_notify = bool(event.get("notify", False))
    findings = _extract_findings(event)

    results: list[RemediationResult] = []
    for finding in findings:
        rule = active_registry.get(finding.rule_id)
        if rule is None:
            result = RemediationResult(
                rule_id=finding.rule_id,
                resource_id=finding.resource_id,
                region=finding.region,
                status=FindingStatus.FAILED.value,
                message=f"Unknown rule ID '{finding.rule_id}'.",
                actor_arn=finding.actor_arn,
            )
            record_remediation_metric(succeeded=False)
        else:
            result = rule.remediate(
                session=session,
                finding=finding,
                dry_run=effective_dry_run,
                allowlist=config.remediation_allowlist,
            )
            if result.status == FindingStatus.REMEDIATED.value:
                record_remediation_metric(succeeded=True)
            elif result.status == FindingStatus.FAILED.value:
                record_remediation_metric(succeeded=False)

        repo.record_remediation(finding=finding, result=result)
        if should_notify:
            active_notifier.send_realtime_alert(finding=finding, result=result)
        results.append(result)

        logger.info(
            "Processed remediation request",
            extra={
                "rule_id": finding.rule_id,
                "resource_id": finding.resource_id,
                "status": result.status,
                "dry_run": effective_dry_run,
            },
        )

    return {
        "dry_run": effective_dry_run,
        "count": len(results),
        "results": [r.to_dict() for r in results],
    }


@logger.inject_lambda_context(log_event=True)
@tracer.capture_lambda_handler
@metrics.log_metrics(capture_cold_start_metric=True)
def lambda_handler(event: dict[str, Any], context: Any) -> dict[str, Any]:
    """AWS Lambda entrypoint running under the least-privilege remediator IAM role."""
    config = AppConfig.from_env()
    return run_remediation(event=event, session=_SESSION, config=config)
