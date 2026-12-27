"""Phase 6 live demo verifier: inspect SG revocation, DynamoDB audit trail, and S3 reports."""

from __future__ import annotations

import argparse
import json
import sys
from typing import Any

import boto3
from boto3.dynamodb.conditions import Key


def verify_live_state(
    region: str,
    security_group_id: str | None = None,
    findings_table: str = "cloudshield-findings-dev",
    reports_bucket: str | None = None,
    session: boto3.Session | None = None,
) -> dict[str, Any]:
    """Verify CloudShield remediation outcomes on a live or mocked AWS environment."""
    aws_session = session or boto3.Session(region_name=region)
    report: dict[str, Any] = {
        "region": region,
        "security_group_open_ssh": None,
        "sec001_audit_records": 0,
        "recent_s3_reports": [],
    }

    if security_group_id:
        ec2 = aws_session.client("ec2", region_name=region)
        sg = ec2.describe_security_groups(GroupIds=[security_group_id])["SecurityGroups"][0]
        ssh_open = any(
            (
                perm.get("FromPort", -1) <= 22 <= perm.get("ToPort", -1)
                or perm.get("IpProtocol") == "-1"
            )
            and any(r.get("CidrIp") == "0.0.0.0/0" for r in perm.get("IpRanges", []))
            for perm in sg.get("IpPermissions", [])
        )
        report["security_group_open_ssh"] = ssh_open

    if findings_table:
        table = aws_session.resource("dynamodb", region_name=region).Table(findings_table)
        resp = table.query(KeyConditionExpression=Key("pk").eq("RULE#SEC-001"), Limit=20)
        report["sec001_audit_records"] = len(resp.get("Items", []))

    if reports_bucket:
        s3 = aws_session.client("s3", region_name=region)
        objs = s3.list_objects_v2(Bucket=reports_bucket, Prefix="reports/").get("Contents", [])
        report["recent_s3_reports"] = [o["Key"] for o in objs[-5:]]

    return report


def main() -> None:
    parser = argparse.ArgumentParser(description="Verify CloudShield live demo execution.")
    parser.add_argument("--region", default="ap-southeast-1")
    parser.add_argument("--sg-id", default=None, help="Demo Security Group ID from test-fixtures.")
    parser.add_argument("--findings-table", default="cloudshield-findings-dev")
    parser.add_argument("--reports-bucket", default=None)
    args = parser.parse_args()

    summary = verify_live_state(
        region=args.region,
        security_group_id=args.sg_id,
        findings_table=args.findings_table,
        reports_bucket=args.reports_bucket,
    )
    print(json.dumps(summary, indent=2))
    if summary["security_group_open_ssh"] is True:
        print("WARNING: Security Group still has port 22 open to 0.0.0.0/0.", file=sys.stderr)
        sys.exit(1)


if __name__ == "__main__":
    main()
