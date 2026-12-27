"""Runtime configuration loader and cached SSM Parameter Store reader."""

from __future__ import annotations

import os
from dataclasses import dataclass, field

import boto3
from botocore.exceptions import ClientError

DEFAULT_ALLOWLIST = ("FIN-001", "FIN-002", "FIN-005", "SEC-001", "SEC-002", "SEC-003")


def _parse_bool(value: str | None, default: bool = True) -> bool:
    if value is None:
        return default
    return value.strip().lower() in {"1", "true", "yes", "on"}


def _parse_csv(value: str | None, default: tuple[str, ...]) -> tuple[str, ...]:
    if value is None or not value.strip():
        return default
    return tuple(item.strip() for item in value.split(",") if item.strip())


@dataclass(frozen=True)
class AppConfig:
    """Centralized application settings sourced from environment variables."""

    environment: str = "dev"
    regions: tuple[str, ...] = ("ap-southeast-1",)
    dry_run: bool = True
    findings_table: str = ""
    reports_bucket: str = ""
    sns_topic_arn: str = ""
    remediator_function_name: str = ""
    remediation_allowlist: frozenset[str] = field(
        default_factory=lambda: frozenset(DEFAULT_ALLOWLIST)
    )
    ebs_unattached_days: int = 7
    max_snapshot_age_days: int = 90
    stopped_ec2_days: int = 30
    default_log_retention_days: int = 30
    iam_key_max_age_days: int = 90
    audit_ttl_days: int = 90
    telegram_token_param: str = "/cloudshield/dev/telegram_bot_token"
    telegram_chat_id_param: str = "/cloudshield/dev/telegram_chat_id"
    slack_webhook_param: str = "/cloudshield/dev/slack_webhook_url"

    @classmethod
    def from_env(cls) -> AppConfig:
        """Build configuration from current process environment variables."""
        env = os.getenv("ENV", "dev").strip() or "dev"
        regions = _parse_csv(
            os.getenv("TARGET_REGIONS") or os.getenv("AWS_REGION"),
            ("ap-southeast-1",),
        )
        allowlist = frozenset(_parse_csv(os.getenv("REMEDIATION_ALLOWLIST"), DEFAULT_ALLOWLIST))

        return cls(
            environment=env,
            regions=regions,
            dry_run=_parse_bool(os.getenv("DRY_RUN"), default=True),
            findings_table=os.getenv("FINDINGS_TABLE", "").strip(),
            reports_bucket=os.getenv("REPORTS_BUCKET", "").strip(),
            sns_topic_arn=os.getenv("SNS_TOPIC_ARN", "").strip(),
            remediator_function_name=os.getenv("REMEDIATOR_FUNCTION_NAME", "").strip(),
            remediation_allowlist=allowlist,
            ebs_unattached_days=int(os.getenv("EBS_UNATTACHED_DAYS", "7")),
            max_snapshot_age_days=int(os.getenv("MAX_SNAPSHOT_AGE_DAYS", "90")),
            stopped_ec2_days=int(os.getenv("STOPPED_EC2_DAYS", "30")),
            default_log_retention_days=int(os.getenv("DEFAULT_LOG_RETENTION_DAYS", "30")),
            iam_key_max_age_days=int(os.getenv("IAM_KEY_MAX_AGE_DAYS", "90")),
            audit_ttl_days=int(os.getenv("AUDIT_TTL_DAYS", "90")),
            telegram_token_param=os.getenv(
                "SSM_TELEGRAM_TOKEN_PARAM", f"/cloudshield/{env}/telegram_bot_token"
            ).strip(),
            telegram_chat_id_param=os.getenv(
                "SSM_TELEGRAM_CHAT_ID_PARAM", f"/cloudshield/{env}/telegram_chat_id"
            ).strip(),
            slack_webhook_param=os.getenv(
                "SSM_SLACK_WEBHOOK_PARAM", f"/cloudshield/{env}/slack_webhook_url"
            ).strip(),
        )


class SSMParameterCache:
    """In-memory cold-start cache for encrypted SSM Parameter Store secrets."""

    def __init__(self, session: boto3.Session, region: str) -> None:
        self._ssm = session.client("ssm", region_name=region)
        self._cache: dict[str, str | None] = {}

    def get(self, name: str) -> str | None:
        """Fetch and decrypt a parameter from SSM once per Lambda execution environment."""
        if not name:
            return None
        if name in self._cache:
            return self._cache[name]
        try:
            response = self._ssm.get_parameter(Name=name, WithDecryption=True)
            value = response["Parameter"]["Value"]
            self._cache[name] = value
            return value
        except ClientError:
            self._cache[name] = None
            return None

    def clear(self) -> None:
        """Clear cached parameter values."""
        self._cache.clear()
