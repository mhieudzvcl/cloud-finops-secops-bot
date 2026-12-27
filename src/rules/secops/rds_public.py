"""SEC-005: Detect RDS DB instances configured with PubliclyAccessible=True."""

from __future__ import annotations

import boto3
from botocore.exceptions import ClientError

from src.common.models import Category, Finding, Severity
from src.rules.base import BaseRule


class RdsPublicAccessRule(BaseRule):
    """Detects publicly accessible Amazon RDS database instances (critical alert only)."""

    rule_id = "SEC-005"
    name = "Publicly Accessible RDS Instances"
    category = Category.SECOPS.value
    severity = Severity.CRITICAL.value
    supports_remediation = False

    @staticmethod
    def _get_rds_tags(rds_client: boto3.client, db_arn: str) -> dict[str, str]:
        if not db_arn:
            return {}
        try:
            resp = rds_client.list_tags_for_resource(ResourceName=db_arn)
            return {t["Key"]: t["Value"] for t in resp.get("TagList", [])}
        except ClientError:
            return {}

    def scan(self, session: boto3.Session, region: str) -> list[Finding]:
        rds = session.client("rds", region_name=region)
        findings: list[Finding] = []
        paginator = rds.get_paginator("describe_db_instances")

        for page in paginator.paginate():
            for db in page.get("DBInstances", []):
                if not db.get("PubliclyAccessible", False):
                    continue

                db_id = db["DBInstanceIdentifier"]
                engine = db.get("Engine", "unknown")
                db_arn = db.get("DBInstanceArn", "")
                tags = self._get_rds_tags(rds, db_arn)

                findings.append(
                    Finding(
                        rule_id=self.rule_id,
                        category=self.category,
                        severity=self.severity,
                        resource_id=db_id,
                        region=region,
                        description=(
                            f"RDS instance '{db_id}' (engine: {engine}) has "
                            "PubliclyAccessible=True, exposing the database to the internet."
                        ),
                        tags=tags,
                        metadata={
                            "engine": engine,
                            "db_instance_arn": db_arn,
                            "endpoint": db.get("Endpoint", {}).get("Address", ""),
                        },
                    )
                )

        return findings
