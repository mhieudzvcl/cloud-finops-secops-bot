"""SEC-001: Detect and auto-revoke Security Group rules exposing admin ports to the internet."""

from __future__ import annotations

from typing import Any

import boto3
from botocore.exceptions import ClientError

from src.common.models import Category, Finding, FindingStatus, RemediationResult, Severity
from src.rules.base import BaseRule

SENSITIVE_PORTS: frozenset[int] = frozenset({22, 3389, 3306, 5432})
OPEN_IPV4_CIDR = "0.0.0.0/0"
OPEN_IPV6_CIDR = "::/0"


class OpenAdminPortsRule(BaseRule):
    """Detects Security Groups allowing 0.0.0.0/0 or ::/0 on SSH/RDP/DB ports or all traffic."""

    rule_id = "SEC-001"
    name = "Security Group Open Admin Ports"
    category = Category.SECOPS.value
    severity = Severity.CRITICAL.value
    supports_remediation = True

    def _inspect_security_group(
        self,
        sg: dict[str, Any],
        region: str,
        actor_arn: str = "",
    ) -> list[Finding]:
        findings: list[Finding] = []
        group_id = sg["GroupId"]
        group_name = sg.get("GroupName", "")
        tags = {t["Key"]: t["Value"] for t in sg.get("Tags", [])}

        for perm in sg.get("IpPermissions", []):
            protocol = str(perm.get("IpProtocol", ""))
            from_port = perm.get("FromPort")
            to_port = perm.get("ToPort")

            if protocol == "-1":
                exposed_ports = sorted(SENSITIVE_PORTS)
                port_label = "ALL ports (-1)"
            else:
                if from_port is None or to_port is None:
                    continue
                exposed_ports = sorted(p for p in SENSITIVE_PORTS if from_port <= p <= to_port)
                if not exposed_ports:
                    continue
                port_label = f"ports {exposed_ports}"

            open_v4 = [
                {"CidrIp": r["CidrIp"]}
                for r in perm.get("IpRanges", [])
                if r.get("CidrIp") == OPEN_IPV4_CIDR
            ]
            open_v6 = [
                {"CidrIpv6": r["CidrIpv6"]}
                for r in perm.get("Ipv6Ranges", [])
                if r.get("CidrIpv6") == OPEN_IPV6_CIDR
            ]
            if not open_v4 and not open_v6:
                continue

            revoke_permission: dict[str, Any] = {"IpProtocol": protocol}
            if from_port is not None:
                revoke_permission["FromPort"] = from_port
            if to_port is not None:
                revoke_permission["ToPort"] = to_port
            if open_v4:
                revoke_permission["IpRanges"] = open_v4
            if open_v6:
                revoke_permission["Ipv6Ranges"] = open_v6

            cidrs = [r["CidrIp"] for r in open_v4] + [r["CidrIpv6"] for r in open_v6]
            findings.append(
                Finding(
                    rule_id=self.rule_id,
                    category=self.category,
                    severity=self.severity,
                    resource_id=group_id,
                    region=region,
                    description=(
                        f"Security Group {group_id} ({group_name}) exposes {port_label} "
                        f"to {', '.join(cidrs)}."
                    ),
                    tags=tags,
                    actor_arn=actor_arn,
                    metadata={
                        "group_name": group_name,
                        "exposed_ports": exposed_ports,
                        "open_cidrs": cidrs,
                        "permission": revoke_permission,
                    },
                )
            )

        return findings

    def scan(self, session: boto3.Session, region: str) -> list[Finding]:
        ec2 = session.client("ec2", region_name=region)
        findings: list[Finding] = []
        paginator = ec2.get_paginator("describe_security_groups")

        for page in paginator.paginate():
            for sg in page.get("SecurityGroups", []):
                findings.extend(self._inspect_security_group(sg, region))

        return findings

    def scan_security_group(
        self,
        session: boto3.Session,
        region: str,
        group_id: str,
        actor_arn: str = "",
    ) -> list[Finding]:
        """Targeted scan of a single Security Group triggered by a real-time CloudTrail event."""
        ec2 = session.client("ec2", region_name=region)
        try:
            response = ec2.describe_security_groups(GroupIds=[group_id])
        except ClientError:
            return []

        findings: list[Finding] = []
        for sg in response.get("SecurityGroups", []):
            findings.extend(self._inspect_security_group(sg, region, actor_arn=actor_arn))
        return findings

    def dry_run_message(self, finding: Finding) -> str:
        ports = finding.metadata.get("exposed_ports", [])
        cidrs = finding.metadata.get("open_cidrs", [])
        return (
            f"Dry-run: would revoke ingress on {finding.resource_id} for ports {ports} from {cidrs}"
        )

    def _execute_remediation(
        self,
        session: boto3.Session,
        finding: Finding,
    ) -> RemediationResult:
        ec2 = session.client("ec2", region_name=finding.region)
        permission = finding.metadata["permission"]
        ec2.revoke_security_group_ingress(
            GroupId=finding.resource_id,
            IpPermissions=[permission],
        )
        ports = finding.metadata.get("exposed_ports", [])
        cidrs = finding.metadata.get("open_cidrs", [])
        return RemediationResult(
            rule_id=self.rule_id,
            resource_id=finding.resource_id,
            region=finding.region,
            status=FindingStatus.REMEDIATED.value,
            message=(
                f"Revoked public ingress on Security Group {finding.resource_id} "
                f"(ports {ports}, CIDRs {cidrs})."
            ),
            action_taken=f"revoke_security_group_ingress:{finding.resource_id}",
            actor_arn=finding.actor_arn,
        )
