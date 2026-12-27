"""FIN-001: Detect unattached EBS volumes and optionally snapshot/clean them."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

import boto3

from src.common.models import Category, Finding, FindingStatus, RemediationResult, Severity
from src.rules.base import BaseRule

EBS_MONTHLY_PRICE_PER_GB: dict[str, float] = {
    "gp3": 0.08,
    "gp2": 0.10,
    "io1": 0.125,
    "io2": 0.125,
    "st1": 0.045,
    "sc1": 0.015,
    "standard": 0.05,
}
DEFAULT_EBS_PRICE_PER_GB = 0.08


class UnattachedEbsVolumesRule(BaseRule):
    """Detects EBS volumes in 'available' state older than min_age_days."""

    rule_id = "FIN-001"
    name = "Unattached EBS Volumes"
    category = Category.FINOPS.value
    severity = Severity.MEDIUM.value
    supports_remediation = True

    def __init__(self, min_age_days: int = 7) -> None:
        self.min_age_days = min_age_days

    @staticmethod
    def estimate_monthly_cost(size_gb: int, volume_type: str) -> float:
        rate = EBS_MONTHLY_PRICE_PER_GB.get(volume_type, DEFAULT_EBS_PRICE_PER_GB)
        return round(size_gb * rate, 2)

    def scan(
        self,
        session: boto3.Session,
        region: str,
        now: datetime | None = None,
    ) -> list[Finding]:
        ec2 = session.client("ec2", region_name=region)
        current_time = now or datetime.now(UTC)
        cutoff = current_time - timedelta(days=self.min_age_days)
        findings: list[Finding] = []

        paginator = ec2.get_paginator("describe_volumes")
        for page in paginator.paginate(Filters=[{"Name": "status", "Values": ["available"]}]):
            for vol in page.get("Volumes", []):
                create_time: datetime = vol["CreateTime"]
                if create_time.tzinfo is None:
                    create_time = create_time.replace(tzinfo=UTC)
                if create_time > cutoff:
                    continue

                vol_id = vol["VolumeId"]
                size_gb = int(vol.get("Size", 0))
                vol_type = str(vol.get("VolumeType", "gp3"))
                age_days = max(0, (current_time - create_time).days)
                tags = {t["Key"]: t["Value"] for t in vol.get("Tags", [])}
                monthly_savings = self.estimate_monthly_cost(size_gb, vol_type)

                findings.append(
                    Finding(
                        rule_id=self.rule_id,
                        category=self.category,
                        severity=self.severity,
                        resource_id=vol_id,
                        region=region,
                        description=(
                            f"Unattached {vol_type} EBS volume ({size_gb} GB) in 'available' "
                            f"state for {age_days} days (~${monthly_savings:.2f}/month)."
                        ),
                        estimated_monthly_savings_usd=monthly_savings,
                        tags=tags,
                        metadata={
                            "size_gb": size_gb,
                            "volume_type": vol_type,
                            "age_days": age_days,
                            "availability_zone": vol.get("AvailabilityZone", ""),
                        },
                    )
                )

        return findings

    def dry_run_message(self, finding: Finding) -> str:
        auto_clean = finding.tags.get("auto-clean", "").lower() == "true"
        if auto_clean:
            return f"Dry-run: would snapshot and delete unattached EBS volume {finding.resource_id}"
        return (
            f"Dry-run: would create safety snapshot for unattached EBS volume "
            f"{finding.resource_id} and keep volume for manual review"
        )

    def _execute_remediation(
        self,
        session: boto3.Session,
        finding: Finding,
    ) -> RemediationResult:
        ec2 = session.client("ec2", region_name=finding.region)
        snapshot = ec2.create_snapshot(
            VolumeId=finding.resource_id,
            Description=f"CloudShield FinOps safety snapshot for {finding.resource_id}",
        )
        snapshot_id = snapshot["SnapshotId"]

        auto_clean = finding.tags.get("auto-clean", "").lower() == "true"
        if auto_clean:
            ec2.delete_volume(VolumeId=finding.resource_id)
            return RemediationResult(
                rule_id=self.rule_id,
                resource_id=finding.resource_id,
                region=finding.region,
                status=FindingStatus.REMEDIATED.value,
                message=(
                    f"Created backup snapshot {snapshot_id} and deleted volume "
                    f"{finding.resource_id} (auto-clean=true)."
                ),
                action_taken=f"create_snapshot:{snapshot_id},delete_volume:{finding.resource_id}",
                actor_arn=finding.actor_arn,
            )

        return RemediationResult(
            rule_id=self.rule_id,
            resource_id=finding.resource_id,
            region=finding.region,
            status=FindingStatus.REMEDIATED.value,
            message=(
                f"Created safety snapshot {snapshot_id} for {finding.resource_id}; "
                "volume retained because auto-clean=true tag is not set."
            ),
            action_taken=f"create_snapshot:{snapshot_id}",
            actor_arn=finding.actor_arn,
        )
