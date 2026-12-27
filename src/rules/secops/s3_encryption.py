"""SEC-003: Detect S3 buckets without default server-side encryption and enforce SSE-S3."""

from __future__ import annotations

import boto3
from botocore.exceptions import ClientError

from src.common.models import Category, Finding, FindingStatus, RemediationResult, Severity
from src.rules.base import BaseRule
from src.rules.secops.s3_public_access import _get_bucket_region, _get_bucket_tags


class S3DefaultEncryptionRule(BaseRule):
    """Detects S3 buckets lacking default encryption and enables AES256 (SSE-S3)."""

    rule_id = "SEC-003"
    name = "S3 Bucket Default Encryption Disabled"
    category = Category.SECOPS.value
    severity = Severity.HIGH.value
    supports_remediation = True
    is_global = True

    def scan_bucket(
        self,
        session: boto3.Session,
        region: str,
        bucket_name: str,
        actor_arn: str = "",
    ) -> list[Finding]:
        """Targeted scan of a single S3 bucket for default encryption."""
        s3 = session.client("s3", region_name=region)
        encrypted = False

        try:
            resp = s3.get_bucket_encryption(Bucket=bucket_name)
            rules = resp.get("ServerSideEncryptionConfiguration", {}).get("Rules", [])
            for rule in rules:
                algo = rule.get("ApplyServerSideEncryptionByDefault", {}).get("SSEAlgorithm")
                if algo in {"AES256", "aws:kms", "aws:kms:dsse"}:
                    encrypted = True
                    break
        except ClientError as exc:
            error_code = exc.response.get("Error", {}).get("Code", "")
            if error_code == "NoSuchBucket":
                return []
            if error_code != "ServerSideEncryptionConfigurationNotFoundError":
                raise

        if encrypted:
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
                    f"S3 bucket '{bucket_name}' does not have default "
                    "server-side encryption enabled."
                ),
                tags=tags,
                actor_arn=actor_arn,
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
            f"Dry-run: would enable SSE-S3 (AES256) default encryption on bucket "
            f"'{finding.resource_id}'"
        )

    def _execute_remediation(
        self,
        session: boto3.Session,
        finding: Finding,
    ) -> RemediationResult:
        s3 = session.client("s3", region_name=finding.region)
        s3.put_bucket_encryption(
            Bucket=finding.resource_id,
            ServerSideEncryptionConfiguration={
                "Rules": [
                    {
                        "ApplyServerSideEncryptionByDefault": {"SSEAlgorithm": "AES256"},
                        "BucketKeyEnabled": True,
                    }
                ]
            },
        )
        return RemediationResult(
            rule_id=self.rule_id,
            resource_id=finding.resource_id,
            region=finding.region,
            status=FindingStatus.REMEDIATED.value,
            message=(
                f"Enabled SSE-S3 (AES256) default encryption on bucket '{finding.resource_id}'."
            ),
            action_taken=f"put_bucket_encryption:AES256:{finding.resource_id}",
            actor_arn=finding.actor_arn,
        )
