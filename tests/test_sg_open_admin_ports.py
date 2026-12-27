"""Unit tests for SEC-001: Security Group Open Admin Ports."""

from __future__ import annotations

import boto3
from moto import mock_aws

from src.common.models import FindingStatus
from src.rules.secops.sg_open_admin_ports import OpenAdminPortsRule


@mock_aws
def test_detects_and_remediates_open_ssh() -> None:
    session = boto3.Session(region_name="ap-southeast-1")
    ec2 = session.client("ec2")
    vpc_id = ec2.create_vpc(CidrBlock="10.0.0.0/16")["Vpc"]["VpcId"]
    sg_id = ec2.create_security_group(GroupName="bad-sg", Description="Open SSH", VpcId=vpc_id)[
        "GroupId"
    ]
    ec2.authorize_security_group_ingress(
        GroupId=sg_id,
        IpPermissions=[
            {
                "IpProtocol": "tcp",
                "FromPort": 22,
                "ToPort": 22,
                "IpRanges": [
                    {"CidrIp": "0.0.0.0/0"},
                    {"CidrIp": "10.0.0.0/8"},
                ],
            }
        ],
    )

    rule = OpenAdminPortsRule()
    findings = rule.scan(session, "ap-southeast-1")
    assert len(findings) == 1
    assert findings[0].resource_id == sg_id
    assert findings[0].metadata["exposed_ports"] == [22]

    # 1. Dry-run must leave the Security Group unchanged
    dry_res = rule.remediate(session, findings[0], dry_run=True)
    assert dry_res.status == FindingStatus.DRY_RUN.value
    assert len(rule.scan(session, "ap-southeast-1")) == 1

    # 2. Active remediation revokes 0.0.0.0/0 while preserving corporate 10.0.0.0/8
    active_res = rule.remediate(session, findings[0], dry_run=False)
    assert active_res.status == FindingStatus.REMEDIATED.value
    assert len(rule.scan(session, "ap-southeast-1")) == 0

    sg = ec2.describe_security_groups(GroupIds=[sg_id])["SecurityGroups"][0]
    remaining_cidrs = [r["CidrIp"] for p in sg["IpPermissions"] for r in p.get("IpRanges", [])]
    assert "10.0.0.0/8" in remaining_cidrs
    assert "0.0.0.0/0" not in remaining_cidrs


@mock_aws
def test_detects_ipv6_and_all_traffic_rules() -> None:
    session = boto3.Session(region_name="ap-southeast-1")
    ec2 = session.client("ec2")
    vpc_id = ec2.create_vpc(CidrBlock="10.0.0.0/16")["Vpc"]["VpcId"]
    sg_id = ec2.create_security_group(
        GroupName="open-all-sg", Description="Open All", VpcId=vpc_id
    )["GroupId"]
    ec2.authorize_security_group_ingress(
        GroupId=sg_id,
        IpPermissions=[
            {
                "IpProtocol": "-1",
                "IpRanges": [{"CidrIp": "0.0.0.0/0"}],
                "Ipv6Ranges": [{"CidrIpv6": "::/0"}],
            }
        ],
    )

    rule = OpenAdminPortsRule()
    findings = rule.scan_security_group(
        session, "ap-southeast-1", sg_id, actor_arn="arn:aws:iam::123456789012:user/dev"
    )
    assert len(findings) == 1
    assert findings[0].actor_arn == "arn:aws:iam::123456789012:user/dev"
    assert "::/0" in findings[0].metadata["open_cidrs"]
    assert rule.remediate(session, findings[0], dry_run=False).status == "REMEDIATED"
    assert rule.scan_security_group(session, "ap-southeast-1", sg_id) == []


@mock_aws
def test_respects_ignore_and_exception_tag_exemptions() -> None:
    session = boto3.Session(region_name="ap-southeast-1")
    ec2 = session.client("ec2")
    vpc_id = ec2.create_vpc(CidrBlock="10.0.0.0/16")["Vpc"]["VpcId"]
    sg_id = ec2.create_security_group(
        GroupName="exempt-sg", Description="Approved bastion", VpcId=vpc_id
    )["GroupId"]
    ec2.create_tags(Resources=[sg_id], Tags=[{"Key": "finops:ignore", "Value": "true"}])
    ec2.authorize_security_group_ingress(
        GroupId=sg_id,
        IpPermissions=[
            {
                "IpProtocol": "tcp",
                "FromPort": 3389,
                "ToPort": 3389,
                "IpRanges": [{"CidrIp": "0.0.0.0/0"}],
            }
        ],
    )

    rule = OpenAdminPortsRule()
    findings = rule.scan(session, "ap-southeast-1")
    assert len(findings) == 1
    res = rule.remediate(session, findings[0], dry_run=False)
    assert res.status == FindingStatus.EXEMPTED.value
    assert len(rule.scan(session, "ap-southeast-1")) == 1
