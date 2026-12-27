"""FIN-003: Detect old EBS snapshots not referenced by any registered AMI."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

import boto3

from src.common.models import Category, Finding, Severity
from src.rules.base import BaseRule

SNAPSHOT_MONTHLY_PRICE_PER_GB = 0.05


class OldEbsSnapshotsRule(BaseRule):
    """Detects self-owned EBS snapshots older than max_age_days and detached from AMIs."""

    rule_id = "FIN-003"
    name = "Old Orphaned EBS Snapshots"
    category = Category.FINOPS.value
    severity = Severity.LOW.value
    supports_remediation = False

    def __init__(self, max_age_days: int = 90) -> None:
        self.max_age_days = max_age_days

    def _get_ami_referenced_snapshots(self, ec2_client: boto3.client) -> set[str]:
        referenced: set[str] = set()
        response = ec2_client.describe_images(Owners=["self"])
        for image in response.get("Images", []):
            for mapping in image.get("BlockDeviceMappings", []):
                ebs = mapping.get("Ebs", {})
                if "SnapshotId" in ebs:
                    referenced.add(ebs["SnapshotId"])
        return referenced

    def scan(
        self,
        session: boto3.Session,
        region: str,
        now: datetime | None = None,
    ) -> list[Finding]:
        ec2 = session.client("ec2", region_name=region)
        current_time = now or datetime.now(UTC)
        cutoff = current_time - timedelta(days=self.max_age_days)
        ami_snapshots = self._get_ami_referenced_snapshots(ec2)
        findings: list[Finding] = []

        paginator = ec2.get_paginator("describe_snapshots")
        for page in paginator.paginate(OwnerIds=["self"]):
            for snap in page.get("Snapshots", []):
                snap_id = snap["SnapshotId"]
                if snap_id in ami_snapshots:
                    continue

                start_time: datetime = snap["StartTime"]
                if start_time.tzinfo is None:
                    start_time = start_time.replace(tzinfo=UTC)
                if start_time > cutoff:
                    continue

                size_gb = int(snap.get("VolumeSize", 0))
                age_days = max(0, (current_time - start_time).days)
                monthly_savings = round(size_gb * SNAPSHOT_MONTHLY_PRICE_PER_GB, 2)
                tags = {t["Key"]: t["Value"] for t in snap.get("Tags", [])}

                findings.append(
                    Finding(
                        rule_id=self.rule_id,
                        category=self.category,
                        severity=self.severity,
                        resource_id=snap_id,
                        region=region,
                        description=(
                            f"EBS Snapshot {snap_id} ({size_gb} GB) is {age_days} days old "
                            f"and not linked to any AMI (~${monthly_savings:.2f}/month). "
                            "Review and delete if no longer needed."
                        ),
                        estimated_monthly_savings_usd=monthly_savings,
                        tags=tags,
                        metadata={
                            "size_gb": size_gb,
                            "age_days": age_days,
                            "volume_id": snap.get("VolumeId", ""),
                        },
                    )
                )

        return findings
