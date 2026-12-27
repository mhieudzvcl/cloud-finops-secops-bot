"""Core domain models for CloudShield findings and remediation outcomes."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import UTC, datetime
from enum import StrEnum
from typing import Any


def utc_now_iso() -> str:
    """Return current UTC timestamp in ISO-8601 format with Z suffix."""
    return datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


class Category(StrEnum):
    FINOPS = "FINOPS"
    SECOPS = "SECOPS"


class Severity(StrEnum):
    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"


class FindingStatus(StrEnum):
    DETECTED = "DETECTED"
    REMEDIATED = "REMEDIATED"
    DRY_RUN = "DRY_RUN"
    EXEMPTED = "EXEMPTED"
    FAILED = "FAILED"
    SKIPPED = "SKIPPED"


@dataclass
class Finding:
    """Represents a FinOps cost optimization or SecOps security compliance finding."""

    rule_id: str
    category: str
    severity: str
    resource_id: str
    region: str
    description: str
    estimated_monthly_savings_usd: float = 0.0
    tags: dict[str, str] = field(default_factory=dict)
    actor_arn: str = ""
    status: str = FindingStatus.DETECTED.value
    metadata: dict[str, Any] = field(default_factory=dict)
    detected_at: str = field(default_factory=utc_now_iso)

    def to_dict(self) -> dict[str, Any]:
        """Serialize finding to a JSON-compatible dictionary."""
        return {
            "rule_id": self.rule_id,
            "category": str(self.category),
            "severity": str(self.severity),
            "resource_id": self.resource_id,
            "region": self.region,
            "description": self.description,
            "estimated_monthly_savings_usd": round(float(self.estimated_monthly_savings_usd), 2),
            "tags": dict(self.tags),
            "actor_arn": self.actor_arn,
            "status": str(self.status),
            "metadata": dict(self.metadata),
            "detected_at": self.detected_at,
        }

    @classmethod
    def from_dict(cls, payload: dict[str, Any]) -> Finding:
        """Deserialize finding from a dictionary payload."""
        return cls(
            rule_id=str(payload["rule_id"]),
            category=str(payload["category"]),
            severity=str(payload["severity"]),
            resource_id=str(payload["resource_id"]),
            region=str(payload["region"]),
            description=str(payload["description"]),
            estimated_monthly_savings_usd=float(payload.get("estimated_monthly_savings_usd", 0.0)),
            tags=dict(payload.get("tags", {})),
            actor_arn=str(payload.get("actor_arn", "")),
            status=str(payload.get("status", FindingStatus.DETECTED.value)),
            metadata=dict(payload.get("metadata", {})),
            detected_at=str(payload.get("detected_at", utc_now_iso())),
        )


@dataclass
class RemediationResult:
    """Represents the outcome of evaluating or executing auto-remediation."""

    rule_id: str
    resource_id: str
    region: str
    status: str
    message: str
    action_taken: str = ""
    actor_arn: str = ""
    timestamp: str = field(default_factory=utc_now_iso)

    def to_dict(self) -> dict[str, Any]:
        """Serialize remediation result to a JSON-compatible dictionary."""
        return {
            "rule_id": self.rule_id,
            "resource_id": self.resource_id,
            "region": self.region,
            "status": str(self.status),
            "message": self.message,
            "action_taken": self.action_taken,
            "actor_arn": self.actor_arn,
            "timestamp": self.timestamp,
        }
