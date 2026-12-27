"""Unit tests for all 5 FinOps rules (FIN-001 through FIN-005)."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

import boto3
from moto import mock_aws

from src.common.models import FindingStatus
from src.rules.finops.ebs_unattached import UnattachedEbsVolumesRule
from src.rules.finops.eip_unused import UnusedElasticIpsRule
from src.rules.finops.log_group_retention import LogGroupRetentionRule
from src.rules.finops.old_snapshots import OldEbsSnapshotsRule
from src.rules.finops.stopped_ec2 import StoppedEc2InstancesRule


@mock_aws
def test_fin001_unattached_ebs_detection_and_safe_remediation() -> None:
    session = boto3.Session(region_name="ap-southeast-1")
    ec2 = session.client("ec2")

    vol_keep = ec2.create_volume(AvailabilityZone="ap-southeast-1a", Size=100, VolumeType="gp3")[
        "VolumeId"
    ]
    vol_clean = ec2.create_volume(
        AvailabilityZone="ap-southeast-1a",
        Size=50,
        VolumeType="gp2",
        TagSpecifications=[
            {"ResourceType": "volume", "Tags": [{"Key": "auto-clean", "Value": "true"}]}
        ],
    )["VolumeId"]

    rule = UnattachedEbsVolumesRule(min_age_days=7)
    future_now = datetime.now(UTC) + timedelta(days=10)

    findings = rule.scan(session, "ap-southeast-1", now=future_now)
    by_id = {f.resource_id: f for f in findings}
    assert vol_keep in by_id
    assert vol_clean in by_id
    assert by_id[vol_keep].estimated_monthly_savings_usd == 8.00
    assert by_id[vol_clean].estimated_monthly_savings_usd == 5.00

    # Dry-run creates no snapshots and deletes nothing
    assert rule.remediate(session, by_id[vol_clean], dry_run=True).status == "DRY_RUN"

    # Without auto-clean=true: snapshot created, volume retained
    res_keep = rule.remediate(session, by_id[vol_keep], dry_run=False)
    assert res_keep.status == FindingStatus.REMEDIATED.value
    assert "volume retained" in res_keep.message
    assert len(ec2.describe_volumes(VolumeIds=[vol_keep])["Volumes"]) == 1

    # With auto-clean=true: snapshot created AND volume deleted
    res_clean = rule.remediate(session, by_id[vol_clean], dry_run=False)
    assert res_clean.status == FindingStatus.REMEDIATED.value
    assert "deleted volume" in res_clean.message
    remaining_ids = [v["VolumeId"] for v in ec2.describe_volumes()["Volumes"]]
    assert vol_clean not in remaining_ids
    assert len(ec2.describe_snapshots(OwnerIds=["self"])["Snapshots"]) >= 2


@mock_aws
def test_fin002_unused_elastic_ip_detection_and_release() -> None:
    session = boto3.Session(region_name="ap-southeast-1")
    ec2 = session.client("ec2")

    alloc_unused = ec2.allocate_address(Domain="vpc")["AllocationId"]
    alloc_exempt = ec2.allocate_address(Domain="vpc")["AllocationId"]
    ec2.create_tags(Resources=[alloc_exempt], Tags=[{"Key": "finops:ignore", "Value": "true"}])

    rule = UnusedElasticIpsRule()
    findings = rule.scan(session, "ap-southeast-1")
    by_id = {f.resource_id: f for f in findings}
    assert alloc_unused in by_id
    assert by_id[alloc_unused].estimated_monthly_savings_usd == 3.60

    assert rule.remediate(session, by_id[alloc_exempt], dry_run=False).status == "EXEMPTED"
    assert rule.remediate(session, by_id[alloc_unused], dry_run=True).status == "DRY_RUN"
    assert rule.remediate(session, by_id[alloc_unused], dry_run=False).status == "REMEDIATED"

    remaining_allocs = [a["AllocationId"] for a in ec2.describe_addresses()["Addresses"]]
    assert alloc_unused not in remaining_allocs
    assert alloc_exempt in remaining_allocs


@mock_aws
def test_fin003_old_ebs_snapshots_skips_ami_snapshots() -> None:
    session = boto3.Session(region_name="ap-southeast-1")
    ec2 = session.client("ec2")
    vol_id = ec2.create_volume(AvailabilityZone="ap-southeast-1a", Size=40, VolumeType="gp3")[
        "VolumeId"
    ]
    orphan_snap = ec2.create_snapshot(VolumeId=vol_id, Description="Old backup")["SnapshotId"]
    ami_id = ec2.register_image(
        Name="prod-ami",
        RootDeviceName="/dev/sda1",
        BlockDeviceMappings=[{"DeviceName": "/dev/sda1", "Ebs": {"SnapshotId": orphan_snap}}],
    )["ImageId"]
    ami_snap = ec2.describe_images(ImageIds=[ami_id])["Images"][0]["BlockDeviceMappings"][0]["Ebs"][
        "SnapshotId"
    ]

    rule = OldEbsSnapshotsRule(max_age_days=90)
    future_now = datetime.now(UTC) + timedelta(days=120)
    findings = rule.scan(session, "ap-southeast-1", now=future_now)
    by_id = {f.resource_id: f for f in findings}

    assert orphan_snap in by_id
    assert ami_snap not in by_id
    assert by_id[orphan_snap].estimated_monthly_savings_usd == 2.00
    assert rule.remediate(session, by_id[orphan_snap], dry_run=False).status == "SKIPPED"


@mock_aws
def test_fin004_stopped_ec2_calculates_attached_ebs_cost() -> None:
    session = boto3.Session(region_name="ap-southeast-1")
    ec2 = session.client("ec2")
    inst = ec2.run_instances(
        ImageId="ami-12345678",
        MinCount=1,
        MaxCount=1,
        InstanceType="t3.micro",
        TagSpecifications=[
            {"ResourceType": "instance", "Tags": [{"Key": "Owner", "Value": "alice@corp.io"}]}
        ],
    )["Instances"][0]
    instance_id = inst["InstanceId"]
    ec2.stop_instances(InstanceIds=[instance_id])

    rule = StoppedEc2InstancesRule(min_stopped_days=30)
    future_now = datetime.now(UTC) + timedelta(days=45)
    findings = rule.scan(session, "ap-southeast-1", now=future_now)

    assert len(findings) == 1
    assert findings[0].resource_id == instance_id
    assert findings[0].metadata["owner"] == "alice@corp.io"
    assert findings[0].estimated_monthly_savings_usd > 0
    assert rule.remediate(session, findings[0], dry_run=False).status == "SKIPPED"


@mock_aws
def test_fin005_log_group_retention_and_prod_exemption() -> None:
    session = boto3.Session(region_name="ap-southeast-1")
    logs = session.client("logs")

    logs.create_log_group(logGroupName="/app/dev/api")
    logs.create_log_group(logGroupName="/app/prod/api", tags={"env": "prod"})
    logs.create_log_group(logGroupName="/app/already-set")
    logs.put_retention_policy(logGroupName="/app/already-set", retentionInDays=14)

    rule = LogGroupRetentionRule(retention_days=30)
    findings = rule.scan(session, "ap-southeast-1")
    by_name = {f.resource_id: f for f in findings}

    assert "/app/dev/api" in by_name
    assert "/app/prod/api" in by_name
    assert "/app/already-set" not in by_name

    # Prod log group is automatically exempted from remediation
    assert rule.remediate(session, by_name["/app/prod/api"], dry_run=False).status == "EXEMPTED"

    # Non-prod dry-run then active remediation
    assert rule.remediate(session, by_name["/app/dev/api"], dry_run=True).status == "DRY_RUN"
    res = rule.remediate(session, by_name["/app/dev/api"], dry_run=False)
    assert res.status == FindingStatus.REMEDIATED.value

    updated = logs.describe_log_groups(logGroupNamePrefix="/app/dev/api")["logGroups"][0]
    assert updated["retentionInDays"] == 30
