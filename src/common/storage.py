"""DynamoDB single-table audit repository and S3 daily JSON/CSV report store."""

from __future__ import annotations

import csv
import io
import json
import time
from datetime import UTC, datetime
from decimal import Decimal
from typing import Any

import boto3

from src.common.models import Finding, RemediationResult


class AuditRepository:
    """Persists findings, remediation outcomes, and daily run summaries in DynamoDB."""

    def __init__(
        self,
        session: boto3.Session,
        table_name: str,
        region: str,
        ttl_days: int = 90,
    ) -> None:
        self._table_name = table_name
        self._ttl_days = ttl_days
        self._table = (
            session.resource("dynamodb", region_name=region).Table(table_name)
            if table_name
            else None
        )

    def _ttl_epoch(self) -> int:
        return int(time.time()) + self._ttl_days * 86400

    def record_finding(self, finding: Finding) -> dict[str, Any]:
        """Write a finding audit record using the single-table PK/SK schema."""
        item: dict[str, Any] = {
            "pk": f"RULE#{finding.rule_id}",
            "sk": f"RES#{finding.resource_id}#{finding.detected_at}",
            "rule_id": finding.rule_id,
            "resource_id": finding.resource_id,
            "region": finding.region,
            "category": str(finding.category),
            "severity": str(finding.severity),
            "description": finding.description,
            "estimated_monthly_savings_usd": Decimal(
                str(round(float(finding.estimated_monthly_savings_usd), 2))
            ),
            "status": str(finding.status),
            "actor_arn": finding.actor_arn,
            "detected_at": finding.detected_at,
            "ttl": self._ttl_epoch(),
        }
        if self._table is not None:
            self._table.put_item(Item=item)
        return item

    def record_remediation(
        self,
        finding: Finding,
        result: RemediationResult,
    ) -> dict[str, Any]:
        """Write a remediation audit record tied to the finding and actor."""
        item: dict[str, Any] = {
            "pk": f"RULE#{finding.rule_id}",
            "sk": f"RES#{finding.resource_id}#{result.timestamp}",
            "rule_id": finding.rule_id,
            "resource_id": finding.resource_id,
            "region": finding.region,
            "category": str(finding.category),
            "severity": str(finding.severity),
            "description": finding.description,
            "estimated_monthly_savings_usd": Decimal(
                str(round(float(finding.estimated_monthly_savings_usd), 2))
            ),
            "status": str(result.status),
            "remediation_message": result.message,
            "action_taken": result.action_taken,
            "actor_arn": result.actor_arn or finding.actor_arn,
            "detected_at": finding.detected_at,
            "remediated_at": result.timestamp,
            "ttl": self._ttl_epoch(),
        }
        if self._table is not None:
            self._table.put_item(Item=item)
        return item

    def record_run_summary(
        self,
        run_date: str,
        summary: dict[str, Any],
    ) -> dict[str, Any]:
        """Record a daily audit run summary under PK = RUN#<YYYY-MM-DD>."""
        timestamp = datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
        item: dict[str, Any] = {
            "pk": f"RUN#{run_date}",
            "sk": f"SUMMARY#{timestamp}",
            "total_findings": int(summary.get("total_findings", 0)),
            "finops_findings": int(summary.get("finops_findings", 0)),
            "secops_findings": int(summary.get("secops_findings", 0)),
            "remediated_count": int(summary.get("remediated_count", 0)),
            "estimated_monthly_savings_usd": Decimal(
                str(round(float(summary.get("estimated_monthly_savings_usd", 0.0)), 2))
            ),
            "regions": list(summary.get("regions", [])),
            "dry_run": bool(summary.get("dry_run", True)),
            "ttl": self._ttl_epoch(),
        }
        if self._table is not None:
            self._table.put_item(Item=item)
        return item


class ReportStore:
    """Stores daily JSON and CSV compliance & cost reports in S3."""

    def __init__(self, session: boto3.Session, bucket_name: str, region: str) -> None:
        self._bucket_name = bucket_name
        self._s3 = session.client("s3", region_name=region) if bucket_name else None

    def save_daily_report(
        self,
        findings: list[Finding],
        results: list[RemediationResult],
        run_date: str | None = None,
    ) -> dict[str, str]:
        """Upload both JSON and CSV snapshots of the daily audit to S3."""
        if not self._s3 or not self._bucket_name:
            return {}

        now = datetime.now(UTC)
        date_str = run_date or now.strftime("%Y-%m-%d")
        ts_slug = now.strftime("%Y%m%dT%H%M%SZ")
        prefix = f"reports/{date_str.replace('-', '/')}"

        result_by_key = {(r.rule_id, r.resource_id): r for r in results}
        total_savings = round(sum(f.estimated_monthly_savings_usd for f in findings), 2)

        payload = {
            "generated_at": now.strftime("%Y-%m-%dT%H:%M:%SZ"),
            "run_date": date_str,
            "summary": {
                "total_findings": len(findings),
                "finops_findings": sum(1 for f in findings if f.category == "FINOPS"),
                "secops_findings": sum(1 for f in findings if f.category == "SECOPS"),
                "estimated_monthly_savings_usd": total_savings,
                "estimated_annual_savings_usd": round(total_savings * 12, 2),
            },
            "findings": [f.to_dict() for f in findings],
            "remediations": [r.to_dict() for r in results],
        }

        json_key = f"{prefix}/daily-report-{ts_slug}.json"
        self._s3.put_object(
            Bucket=self._bucket_name,
            Key=json_key,
            Body=json.dumps(payload, indent=2).encode("utf-8"),
            ContentType="application/json",
            ServerSideEncryption="AES256",
        )

        csv_buffer = io.StringIO()
        writer = csv.DictWriter(
            csv_buffer,
            fieldnames=[
                "rule_id",
                "category",
                "severity",
                "region",
                "resource_id",
                "status",
                "estimated_monthly_savings_usd",
                "actor_arn",
                "description",
            ],
        )
        writer.writeheader()
        for finding in findings:
            rem = result_by_key.get((finding.rule_id, finding.resource_id))
            writer.writerow(
                {
                    "rule_id": finding.rule_id,
                    "category": finding.category,
                    "severity": finding.severity,
                    "region": finding.region,
                    "resource_id": finding.resource_id,
                    "status": rem.status if rem else finding.status,
                    "estimated_monthly_savings_usd": round(
                        finding.estimated_monthly_savings_usd, 2
                    ),
                    "actor_arn": finding.actor_arn,
                    "description": finding.description,
                }
            )

        csv_key = f"{prefix}/daily-report-{ts_slug}.csv"
        self._s3.put_object(
            Bucket=self._bucket_name,
            Key=csv_key,
            Body=csv_buffer.getvalue().encode("utf-8"),
            ContentType="text/csv",
            ServerSideEncryption="AES256",
        )

        return {
            "json_uri": f"s3://{self._bucket_name}/{json_key}",
            "csv_uri": f"s3://{self._bucket_name}/{csv_key}",
        }
