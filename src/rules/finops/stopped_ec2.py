"""FIN-004: Detect EC2 instances stopped for an extended period still incurring EBS costs."""

from __future__ import annotations

import re
from datetime import UTC, datetime, timedelta

import boto3

from src.common.models import Category, Finding, Severity
from src.rules.base import BaseRule
from src.rules.finops.ebs_unattached import UnattachedEbsVolumesRule

STOP_TIME_PATTERN = re.compile(r"\((\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}) GMT\)")


class StoppedEc2InstancesRule(BaseRule):
    """Detects EC2 instances stopped longer than min_stopped_days and calculates EBS waste."""

    rule_id = "FIN-004"
    name = "Long-Stopped EC2 Instances"
    category = Category.FINOPS.value
    severity = Severity.MEDIUM.value
    supports_remediation = False

    def __init__(self, min_stopped_days: int = 30) -> None:
        self.min_stopped_days = min_stopped_days

    @staticmethod
    def _extract_stopped_time(instance: dict) -> datetime:
        reason = instance.get("StateTransitionReason", "")
        match = STOP_TIME_PATTERN.search(reason)
        if match:
            return datetime.strptime(match.group(1), "%Y-%m-%d %H:%M:%S").replace(tzinfo=UTC)
        launch_time: datetime = instance["LaunchTime"]
        if launch_time.tzinfo is None:
            launch_time = launch_time.replace(tzinfo=UTC)
        return launch_time

    def scan(
        self,
        session: boto3.Session,
        region: str,
        now: datetime | None = None,
    ) -> list[Finding]:
        ec2 = session.client("ec2", region_name=region)
        current_time = now or datetime.now(UTC)
        cutoff = current_time - timedelta(days=self.min_stopped_days)
        findings: list[Finding] = []

        paginator = ec2.get_paginator("describe_instances")
        pages = paginator.paginate(Filters=[{"Name": "instance-state-name", "Values": ["stopped"]}])

        for page in pages:
            for reservation in page.get("Reservations", []):
                for instance in reservation.get("Instances", []):
                    stopped_at = self._extract_stopped_time(instance)
                    if stopped_at > cutoff:
                        continue

                    instance_id = instance["InstanceId"]
                    tags = {t["Key"]: t["Value"] for t in instance.get("Tags", [])}
                    owner = tags.get("Owner") or tags.get("owner") or "Unassigned"
                    volume_ids = [
                        bdm["Ebs"]["VolumeId"]
                        for bdm in instance.get("BlockDeviceMappings", [])
                        if "Ebs" in bdm and "VolumeId" in bdm["Ebs"]
                    ]

                    total_gb = 0
                    monthly_cost = 0.0
                    if volume_ids:
                        vol_resp = ec2.describe_volumes(VolumeIds=volume_ids)
                        for vol in vol_resp.get("Volumes", []):
                            size_gb = int(vol.get("Size", 0))
                            vol_type = str(vol.get("VolumeType", "gp3"))
                            total_gb += size_gb
                            monthly_cost += UnattachedEbsVolumesRule.estimate_monthly_cost(
                                size_gb, vol_type
                            )

                    monthly_cost = round(monthly_cost, 2)
                    stopped_days = max(0, (current_time - stopped_at).days)

                    findings.append(
                        Finding(
                            rule_id=self.rule_id,
                            category=self.category,
                            severity=self.severity,
                            resource_id=instance_id,
                            region=region,
                            description=(
                                f"EC2 instance {instance_id} (Owner: {owner}) has been stopped "
                                f"for {stopped_days} days with {total_gb} GB attached EBS "
                                f"(~${monthly_cost:.2f}/month)."
                            ),
                            estimated_monthly_savings_usd=monthly_cost,
                            tags=tags,
                            metadata={
                                "owner": owner,
                                "stopped_days": stopped_days,
                                "attached_volume_ids": volume_ids,
                                "attached_ebs_gb": total_gb,
                                "instance_type": instance.get("InstanceType", ""),
                            },
                        )
                    )

        return findings
