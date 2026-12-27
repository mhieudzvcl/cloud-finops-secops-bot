"""FIN-005: Detect CloudWatch Log Groups without retention policies and set retention."""

from __future__ import annotations

import boto3
from botocore.exceptions import ClientError

from src.common.models import Category, Finding, FindingStatus, RemediationResult, Severity
from src.rules.base import BaseRule

LOG_STORAGE_PRICE_PER_GB = 0.03
ESTIMATED_RETENTION_REDUCTION_RATIO = 0.55


class LogGroupRetentionRule(BaseRule):
    """Detects CloudWatch Log Groups set to Never Expire and enforces retention on non-prod."""

    rule_id = "FIN-005"
    name = "CloudWatch Log Groups Without Retention"
    category = Category.FINOPS.value
    severity = Severity.LOW.value
    supports_remediation = True

    def __init__(self, retention_days: int = 30) -> None:
        self.retention_days = retention_days

    @staticmethod
    def _get_log_group_tags(logs_client: boto3.client, log_group: dict) -> dict[str, str]:
        arn = log_group.get("arn", "")
        if arn:
            # Strip trailing ':*' if present because list_tags_for_resource expects base ARN
            clean_arn = arn[:-2] if arn.endswith(":*") else arn
            try:
                resp = logs_client.list_tags_for_resource(resourceArn=clean_arn)
                return dict(resp.get("tags", {}))
            except ClientError:
                pass
        try:
            resp = logs_client.list_tags_log_group(logGroupName=log_group["logGroupName"])
            return dict(resp.get("tags", {}))
        except ClientError:
            return {}

    def is_exempt(self, finding: Finding) -> bool:
        if super().is_exempt(finding):
            return True
        tags_lower = {k.lower(): str(v).strip().lower() for k, v in finding.tags.items()}
        env_tag = tags_lower.get("env") or tags_lower.get("environment") or ""
        return env_tag in {"prod", "production"}

    def scan(self, session: boto3.Session, region: str) -> list[Finding]:
        logs = session.client("logs", region_name=region)
        findings: list[Finding] = []
        paginator = logs.get_paginator("describe_log_groups")

        for page in paginator.paginate():
            for group in page.get("logGroups", []):
                if group.get("retentionInDays") is not None:
                    continue

                name = group["logGroupName"]
                stored_bytes = int(group.get("storedBytes", 0))
                stored_gb = stored_bytes / (1024**3)
                estimated_savings = round(
                    stored_gb * LOG_STORAGE_PRICE_PER_GB * ESTIMATED_RETENTION_REDUCTION_RATIO,
                    2,
                )
                tags = self._get_log_group_tags(logs, group)

                findings.append(
                    Finding(
                        rule_id=self.rule_id,
                        category=self.category,
                        severity=self.severity,
                        resource_id=name,
                        region=region,
                        description=(
                            f"CloudWatch Log Group '{name}' has no retention policy "
                            f"(Never Expire; {stored_gb:.2f} GB stored)."
                        ),
                        estimated_monthly_savings_usd=estimated_savings,
                        tags=tags,
                        metadata={
                            "stored_bytes": stored_bytes,
                            "target_retention_days": self.retention_days,
                        },
                    )
                )

        return findings

    def dry_run_message(self, finding: Finding) -> str:
        return (
            f"Dry-run: would set retention policy to {self.retention_days} days "
            f"on log group '{finding.resource_id}'"
        )

    def _execute_remediation(
        self,
        session: boto3.Session,
        finding: Finding,
    ) -> RemediationResult:
        logs = session.client("logs", region_name=finding.region)
        logs.put_retention_policy(
            logGroupName=finding.resource_id,
            retentionInDays=self.retention_days,
        )
        return RemediationResult(
            rule_id=self.rule_id,
            resource_id=finding.resource_id,
            region=finding.region,
            status=FindingStatus.REMEDIATED.value,
            message=(
                f"Configured {self.retention_days}-day retention policy on "
                f"log group '{finding.resource_id}'."
            ),
            action_taken=f"put_retention_policy:{self.retention_days}d",
            actor_arn=finding.actor_arn,
        )
