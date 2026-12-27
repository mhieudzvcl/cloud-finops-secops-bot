"""SEC-002: Detect S3 buckets without full Block Public Access and re-enable all 4 flags."""

from __future__ import annotations

import boto3
from botocore.exceptions import ClientError

from src.common.models import Category, Finding, FindingStatus, RemediationResult, Severity
from src.rules.base import BaseRule

REQUIRED_PAB_FLAGS = (
    "BlockPublicAcls",
    "IgnorePublicAcls",
    "BlockPublicPolicy",
    "RestrictPublicBuckets",
)


def _get_bucket_tags(s3_client: boto3.client, bucket_name: str) -> dict[str, str]:
    try:
        resp = s3_client.get_bucket_tagging(Bucket=bucket_name)
        return {t["Key"]: t["Value"] for t in resp.get("TagSet", [])}
    except ClientError:
        return {}


def _get_bucket_region(s3_client: boto3.client, bucket_name: str, default_region: str) -> str:
    try:
        loc = s3_client.get_bucket_location(Bucket=bucket_name).get("LocationConstraint")
        return loc or "us-east-1"
    except ClientError:
        return default_region


class S3PublicAccessRule(BaseRule):
    """Detects S3 buckets where any S3 Block Public Access safeguard is disabled."""

    rule_id = "SEC-002"
    name = "S3 Bucket Block Public Access Disabled"
    category = Category.SECOPS.value
    severity = Severity.CRITICAL.value
    supports_remediation = True
    is_global = True

    def scan_bucket(
        self,
        session: boto3.Session,
        region: str,
        bucket_name: str,
        actor_arn: str = "",
    ) -> list[Finding]:
        """Targeted scan of a single S3 bucket for Block Public Access compliance."""
        s3 = session.client("s3", region_name=region)
        disabled_flags: list[str] = []

        try:
            resp = s3.get_public_access_block(Bucket=bucket_name)
            cfg = resp.get("PublicAccessBlockConfiguration", {})
            disabled_flags = [flag for flag in REQUIRED_PAB_FLAGS if not cfg.get(flag, False)]
        except ClientError as exc:
            error_code = exc.response.get("Error", {}).get("Code", "")
            if error_code in {"NoSuchPublicAccessBlockConfiguration", "NoSuchBucket"}:
                if error_code == "NoSuchBucket":
                    return []
                disabled_flags = list(REQUIRED_PAB_FLAGS)
            else:
                raise

        if not disabled_flags:
            return []

        bucket_region = _get_bucket_region(s3, bucket_name, region)
        tags = _get_bucket_tags(s3, bucket_name)
        return [
            Finding(
                rule_id=self.rule_id,
                category=self.category,
                severity=self.severity,
                resource_id=bucket_name,
                region=bucket_region,
                description=(
                    f"S3 bucket '{bucket_name}' has Block Public Access disabled for: "
                    f"{', '.join(disabled_flags)}."
                ),
                tags=tags,
                actor_arn=actor_arn,
                metadata={"disabled_flags": disabled_flags},
            )
        ]

    def scan(self, session: boto3.Session, region: str) -> list[Finding]:
        s3 = session.client("s3", region_name=region)
        findings: list[Finding] = []
        for bucket in s3.list_buckets().get("Buckets", []):
            findings.extend(self.scan_bucket(session, region, bucket["Name"]))
        return findings

    def dry_run_message(self, finding: Finding) -> str:
        return (
            f"Dry-run: would enable all 4 S3 Block Public Access flags on bucket "
            f"'{finding.resource_id}'"
        )

    def _execute_remediation(
        self,
        session: boto3.Session,
        finding: Finding,
    ) -> RemediationResult:
        s3 = session.client("s3", region_name=finding.region)
        s3.put_public_access_block(
            Bucket=finding.resource_id,
            PublicAccessBlockConfiguration={flag: True for flag in REQUIRED_PAB_FLAGS},
        )
        return RemediationResult(
            rule_id=self.rule_id,
            resource_id=finding.resource_id,
            region=finding.region,
            status=FindingStatus.REMEDIATED.value,
            message=(
                f"Enabled all 4 Block Public Access settings on S3 bucket '{finding.resource_id}'."
            ),
            action_taken=f"put_public_access_block:{finding.resource_id}",
            actor_arn=finding.actor_arn,
        )
