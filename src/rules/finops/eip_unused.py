"""FIN-002: Detect unassociated Elastic IPs and optionally release them."""

from __future__ import annotations

import boto3

from src.common.models import Category, Finding, FindingStatus, RemediationResult, Severity
from src.rules.base import BaseRule

EIP_MONTHLY_COST_USD = 3.60


class UnusedElasticIpsRule(BaseRule):
    """Detects allocated Elastic IPs not associated with any EC2 instance or ENI."""

    rule_id = "FIN-002"
    name = "Unassociated Elastic IPs"
    category = Category.FINOPS.value
    severity = Severity.LOW.value
    supports_remediation = True

    def scan(self, session: boto3.Session, region: str) -> list[Finding]:
        ec2 = session.client("ec2", region_name=region)
        response = ec2.describe_addresses()
        findings: list[Finding] = []

        for addr in response.get("Addresses", []):
            if addr.get("AssociationId"):
                continue

            allocation_id = addr.get("AllocationId") or addr.get("PublicIp", "unknown-eip")
            public_ip = addr.get("PublicIp", "")
            tags = {t["Key"]: t["Value"] for t in addr.get("Tags", [])}

            findings.append(
                Finding(
                    rule_id=self.rule_id,
                    category=self.category,
                    severity=self.severity,
                    resource_id=allocation_id,
                    region=region,
                    description=(
                        f"Elastic IP {public_ip} ({allocation_id}) is unassociated "
                        f"and incurs ~${EIP_MONTHLY_COST_USD:.2f}/month."
                    ),
                    estimated_monthly_savings_usd=EIP_MONTHLY_COST_USD,
                    tags=tags,
                    metadata={"allocation_id": allocation_id, "public_ip": public_ip},
                )
            )

        return findings

    def dry_run_message(self, finding: Finding) -> str:
        return f"Dry-run: would release unassociated Elastic IP {finding.resource_id}"

    def _execute_remediation(
        self,
        session: boto3.Session,
        finding: Finding,
    ) -> RemediationResult:
        ec2 = session.client("ec2", region_name=finding.region)
        allocation_id = finding.metadata.get("allocation_id", finding.resource_id)
        ec2.release_address(AllocationId=allocation_id)
        return RemediationResult(
            rule_id=self.rule_id,
            resource_id=finding.resource_id,
            region=finding.region,
            status=FindingStatus.REMEDIATED.value,
            message=f"Released unused Elastic IP {allocation_id}.",
            action_taken=f"release_address:{allocation_id}",
            actor_arn=finding.actor_arn,
        )
