"""SEC-004: Detect IAM users without MFA or with stale active access keys (> 90 days)."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

import boto3
from botocore.exceptions import ClientError

from src.common.models import Category, Finding, Severity
from src.rules.base import BaseRule


class IamHygieneRule(BaseRule):
    """Checks IAM users for missing MFA devices and active access keys exceeding max age."""

    rule_id = "SEC-004"
    name = "IAM Users Without MFA or Stale Access Keys"
    category = Category.SECOPS.value
    severity = Severity.HIGH.value
    supports_remediation = False
    is_global = True

    def __init__(self, max_key_age_days: int = 90) -> None:
        self.max_key_age_days = max_key_age_days

    @staticmethod
    def _get_user_tags(iam_client: boto3.client, username: str) -> dict[str, str]:
        try:
            resp = iam_client.list_user_tags(UserName=username)
            return {t["Key"]: t["Value"] for t in resp.get("Tags", [])}
        except ClientError:
            return {}

    def scan_user(
        self,
        session: boto3.Session,
        region: str,
        username: str,
        now: datetime | None = None,
        actor_arn: str = "",
    ) -> list[Finding]:
        """Inspect a single IAM user for MFA and stale active access keys."""
        iam = session.client("iam", region_name=region)
        current_time = now or datetime.now(UTC)
        cutoff = current_time - timedelta(days=self.max_key_age_days)
        findings: list[Finding] = []

        try:
            mfa_devices = iam.list_mfa_devices(UserName=username).get("MFADevices", [])
            access_keys = iam.list_access_keys(UserName=username).get("AccessKeyMetadata", [])
        except ClientError:
            return []

        tags = self._get_user_tags(iam, username)

        if not mfa_devices:
            findings.append(
                Finding(
                    rule_id=self.rule_id,
                    category=self.category,
                    severity=self.severity,
                    resource_id=f"{username}:mfa",
                    region="global",
                    description=f"IAM user '{username}' does not have an MFA device enabled.",
                    tags=tags,
                    actor_arn=actor_arn,
                    metadata={"username": username, "issue_type": "missing_mfa"},
                )
            )

        for key in access_keys:
            if key.get("Status") != "Active":
                continue
            create_date: datetime = key["CreateDate"]
            if create_date.tzinfo is None:
                create_date = create_date.replace(tzinfo=UTC)
            if create_date <= cutoff:
                age_days = max(0, (current_time - create_date).days)
                key_id = key["AccessKeyId"]
                findings.append(
                    Finding(
                        rule_id=self.rule_id,
                        category=self.category,
                        severity=self.severity,
                        resource_id=f"{username}:{key_id}",
                        region="global",
                        description=(
                            f"IAM user '{username}' has active access key '{key_id}' "
                            f"that is {age_days} days old (limit: {self.max_key_age_days} days). "
                            "Rotate key manually to avoid service disruption."
                        ),
                        tags=tags,
                        actor_arn=actor_arn,
                        metadata={
                            "username": username,
                            "access_key_id": key_id,
                            "age_days": age_days,
                            "issue_type": "stale_access_key",
                        },
                    )
                )

        return findings

    def scan(
        self,
        session: boto3.Session,
        region: str,
        now: datetime | None = None,
    ) -> list[Finding]:
        iam = session.client("iam", region_name=region)
        findings: list[Finding] = []
        paginator = iam.get_paginator("list_users")

        for page in paginator.paginate():
            for user in page.get("Users", []):
                findings.extend(self.scan_user(session, region, user["UserName"], now=now))

        return findings
