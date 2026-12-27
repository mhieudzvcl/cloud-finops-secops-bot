"""Abstract plugin contract and shared safety guardrails for all compliance rules."""

from __future__ import annotations

from abc import ABC, abstractmethod
from collections.abc import Iterable

import boto3
from botocore.exceptions import ClientError

from src.common.models import Finding, FindingStatus, RemediationResult

EXEMPT_IGNORE_TAG = "finops:ignore"
EXEMPT_PROTECTED_TAG = "finops:protected"
EXEMPT_SECOPS_EXCEPTION_TAG = "secops:approved-exception"


class BaseRule(ABC):
    """Base interface implemented by every FinOps and SecOps rule plugin."""

    rule_id: str = ""
    name: str = ""
    category: str = ""
    severity: str = ""
    supports_remediation: bool = False
    is_global: bool = False

    @abstractmethod
    def scan(self, session: boto3.Session, region: str) -> list[Finding]:
        """Scan an AWS region (or global service) and return detected findings."""

    def is_exempt(self, finding: Finding) -> bool:
        """Return True if resource tags explicitly exempt it from auto-remediation."""
        tags_lower = {k.lower(): str(v).strip() for k, v in finding.tags.items()}
        if tags_lower.get(EXEMPT_IGNORE_TAG, "").lower() == "true":
            return True
        if tags_lower.get(EXEMPT_PROTECTED_TAG, "").lower() == "true":
            return True
        return bool(tags_lower.get(EXEMPT_SECOPS_EXCEPTION_TAG, ""))

    def can_remediate(
        self,
        finding: Finding,
        dry_run: bool = True,
        allowlist: Iterable[str] | None = None,
    ) -> tuple[bool, str]:
        """Evaluate all safety guardrails before running a remediation action."""
        if not self.supports_remediation:
            return False, FindingStatus.SKIPPED.value
        if self.is_exempt(finding):
            return False, FindingStatus.EXEMPTED.value
        if allowlist is not None and self.rule_id not in set(allowlist):
            return False, FindingStatus.SKIPPED.value
        if dry_run:
            return False, FindingStatus.DRY_RUN.value
        return True, FindingStatus.REMEDIATED.value

    def dry_run_message(self, finding: Finding) -> str:
        """Human-readable description of what would happen when DRY_RUN=false."""
        return f"Dry-run: would remediate {finding.rule_id} on {finding.resource_id}"

    def _execute_remediation(
        self,
        session: boto3.Session,
        finding: Finding,
    ) -> RemediationResult:
        """Rule-specific AWS API call to fix the finding. Override in subclasses."""
        return RemediationResult(
            rule_id=self.rule_id,
            resource_id=finding.resource_id,
            region=finding.region,
            status=FindingStatus.SKIPPED.value,
            message="Auto-remediation is not supported for this rule.",
            actor_arn=finding.actor_arn,
        )

    def remediate(
        self,
        session: boto3.Session,
        finding: Finding,
        dry_run: bool = True,
        allowlist: Iterable[str] | None = None,
    ) -> RemediationResult:
        """Safely execute remediation after enforcing all production guardrails."""
        allowed, reason_status = self.can_remediate(
            finding=finding,
            dry_run=dry_run,
            allowlist=allowlist,
        )
        if not allowed:
            if reason_status == FindingStatus.EXEMPTED.value:
                msg = f"Exempted by resource tag on {finding.resource_id}; no action taken."
            elif reason_status == FindingStatus.DRY_RUN.value:
                msg = self.dry_run_message(finding)
            else:
                msg = f"Rule {self.rule_id} is alert-only or not allowlisted for auto-remediation."
            return RemediationResult(
                rule_id=self.rule_id,
                resource_id=finding.resource_id,
                region=finding.region,
                status=reason_status,
                message=msg,
                actor_arn=finding.actor_arn,
            )

        try:
            return self._execute_remediation(session, finding)
        except (ClientError, Exception) as exc:  # noqa: BLE001
            return RemediationResult(
                rule_id=self.rule_id,
                resource_id=finding.resource_id,
                region=finding.region,
                status=FindingStatus.FAILED.value,
                message=f"Remediation failed: {exc}",
                actor_arn=finding.actor_arn,
            )
