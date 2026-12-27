"""Lambda handler for EventBridge Scheduler daily FinOps & SecOps audit."""

from __future__ import annotations

import json
from datetime import UTC, datetime
from typing import Any

import boto3

from src.common.config import AppConfig
from src.common.models import Category, Finding, FindingStatus, RemediationResult
from src.common.notifier import Notifier
from src.common.observability import logger, metrics, record_scan_metrics, tracer
from src.common.storage import AuditRepository, ReportStore
from src.rules.registry import RuleRegistry, build_default_registry

# Reusable cold-start AWS session
_SESSION = boto3.Session()


def _invoke_remediator(
    session: boto3.Session,
    function_name: str,
    region: str,
    finding: Finding,
) -> RemediationResult:
    """Delegate write remediation to the isolated Scoped Remediator Lambda."""
    lambda_client = session.client("lambda", region_name=region)
    response = lambda_client.invoke(
        FunctionName=function_name,
        InvocationType="RequestResponse",
        Payload=json.dumps({"finding": finding.to_dict(), "notify": False}).encode("utf-8"),
    )
    raw_payload = response["Payload"].read().decode("utf-8")
    parsed = json.loads(raw_payload) if raw_payload else {}
    results = parsed.get("results", [])
    if results:
        item = results[0]
        return RemediationResult(
            rule_id=item["rule_id"],
            resource_id=item["resource_id"],
            region=item["region"],
            status=item["status"],
            message=item.get("message", ""),
            action_taken=item.get("action_taken", ""),
            actor_arn=item.get("actor_arn", finding.actor_arn),
            timestamp=item.get("timestamp", finding.detected_at),
        )
    return RemediationResult(
        rule_id=finding.rule_id,
        resource_id=finding.resource_id,
        region=finding.region,
        status=FindingStatus.FAILED.value,
        message="Remediator Lambda returned an empty response.",
        actor_arn=finding.actor_arn,
    )


def run_daily_scan(
    session: boto3.Session,
    config: AppConfig,
    registry: RuleRegistry | None = None,
    audit_repo: AuditRepository | None = None,
    report_store: ReportStore | None = None,
    notifier: Notifier | None = None,
) -> dict[str, Any]:
    """Execute a full multi-region FinOps + SecOps audit across all registered rules."""
    active_registry = registry or build_default_registry(config)
    primary_region = config.regions[0]
    repo = audit_repo or AuditRepository(
        session=session,
        table_name=config.findings_table,
        region=primary_region,
        ttl_days=config.audit_ttl_days,
    )
    store = report_store or ReportStore(
        session=session,
        bucket_name=config.reports_bucket,
        region=primary_region,
    )
    active_notifier = notifier or Notifier(session=session, config=config)

    all_findings: list[Finding] = []
    all_results: list[RemediationResult] = []
    executed_global_rules: set[str] = set()

    for region in config.regions:
        for rule in active_registry.all():
            if rule.is_global:
                if rule.rule_id in executed_global_rules:
                    continue
                executed_global_rules.add(rule.rule_id)

            try:
                rule_findings = rule.scan(session, region)
            except Exception as exc:  # noqa: BLE001
                logger.exception(
                    "Rule scan failed",
                    extra={"rule_id": rule.rule_id, "region": region, "error": str(exc)},
                )
                continue

            for finding in rule_findings:
                all_findings.append(finding)
                repo.record_finding(finding)

                if rule.supports_remediation and rule.rule_id in config.remediation_allowlist:
                    if config.remediator_function_name:
                        try:
                            res = _invoke_remediator(
                                session=session,
                                function_name=config.remediator_function_name,
                                region=primary_region,
                                finding=finding,
                            )
                        except Exception as exc:  # noqa: BLE001
                            res = RemediationResult(
                                rule_id=finding.rule_id,
                                resource_id=finding.resource_id,
                                region=finding.region,
                                status=FindingStatus.FAILED.value,
                                message=f"Failed to invoke remediator: {exc}",
                                actor_arn=finding.actor_arn,
                            )
                    else:
                        # Scanner stays read-only when no remediator Lambda is attached
                        res = rule.remediate(
                            session=session,
                            finding=finding,
                            dry_run=True,
                            allowlist=config.remediation_allowlist,
                        )
                    all_results.append(res)

    run_date = datetime.now(UTC).strftime("%Y-%m-%d")
    total_savings = round(sum(f.estimated_monthly_savings_usd for f in all_findings), 2)
    summary = {
        "run_date": run_date,
        "regions": list(config.regions),
        "dry_run": config.dry_run,
        "total_findings": len(all_findings),
        "finops_findings": sum(1 for f in all_findings if f.category == Category.FINOPS.value),
        "secops_findings": sum(1 for f in all_findings if f.category == Category.SECOPS.value),
        "remediated_count": sum(
            1 for r in all_results if r.status == FindingStatus.REMEDIATED.value
        ),
        "estimated_monthly_savings_usd": total_savings,
    }

    repo.record_run_summary(run_date=run_date, summary=summary)
    report_uris = store.save_daily_report(
        findings=all_findings,
        results=all_results,
        run_date=run_date,
    )
    record_scan_metrics(len(all_findings), total_savings)
    delivery = active_notifier.send_daily_digest(
        findings=all_findings,
        results=all_results,
        run_date=run_date,
    )

    logger.info(
        "Completed daily CloudShield audit",
        extra={"summary": summary, "report_uris": report_uris, "delivery": delivery},
    )

    return {
        "summary": summary,
        "report_uris": report_uris,
        "delivery": delivery,
        "findings": [f.to_dict() for f in all_findings],
        "remediations": [r.to_dict() for r in all_results],
    }


@logger.inject_lambda_context(log_event=True)
@tracer.capture_lambda_handler
@metrics.log_metrics(capture_cold_start_metric=True)
def lambda_handler(event: dict[str, Any], context: Any) -> dict[str, Any]:
    """AWS Lambda entrypoint invoked by EventBridge Scheduler."""
    config = AppConfig.from_env()
    return run_daily_scan(session=_SESSION, config=config)
