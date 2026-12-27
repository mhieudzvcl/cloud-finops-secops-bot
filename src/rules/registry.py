"""Central plugin registry for all CloudShield FinOps and SecOps rules."""

from __future__ import annotations

from collections.abc import Iterable

from src.common.config import AppConfig
from src.rules.base import BaseRule
from src.rules.finops.ebs_unattached import UnattachedEbsVolumesRule
from src.rules.finops.eip_unused import UnusedElasticIpsRule
from src.rules.finops.log_group_retention import LogGroupRetentionRule
from src.rules.finops.old_snapshots import OldEbsSnapshotsRule
from src.rules.finops.stopped_ec2 import StoppedEc2InstancesRule
from src.rules.secops.iam_hygiene import IamHygieneRule
from src.rules.secops.rds_public import RdsPublicAccessRule
from src.rules.secops.s3_encryption import S3DefaultEncryptionRule
from src.rules.secops.s3_public_access import S3PublicAccessRule
from src.rules.secops.sg_open_admin_ports import OpenAdminPortsRule


class RuleRegistry:
    """Stores and resolves rule plugins by ID or category."""

    def __init__(self, rules: Iterable[BaseRule] | None = None) -> None:
        self._rules: dict[str, BaseRule] = {}
        if rules:
            for rule in rules:
                self.register(rule)

    def register(self, rule: BaseRule) -> None:
        self._rules[rule.rule_id] = rule

    def get(self, rule_id: str) -> BaseRule | None:
        return self._rules.get(rule_id)

    def all(self) -> list[BaseRule]:
        return list(self._rules.values())

    def filter(
        self,
        rule_ids: Iterable[str] | None = None,
        category: str | None = None,
    ) -> list[BaseRule]:
        selected = self.all()
        if rule_ids:
            wanted = {rid.strip().upper() for rid in rule_ids if rid.strip()}
            selected = [r for r in selected if r.rule_id in wanted]
        if category:
            cat_upper = category.strip().upper()
            selected = [r for r in selected if r.category == cat_upper]
        return selected


def build_default_registry(config: AppConfig | None = None) -> RuleRegistry:
    """Instantiate and register all 10 production FinOps and SecOps rules."""
    cfg = config or AppConfig()
    return RuleRegistry(
        rules=[
            UnattachedEbsVolumesRule(min_age_days=cfg.ebs_unattached_days),
            UnusedElasticIpsRule(),
            OldEbsSnapshotsRule(max_age_days=cfg.max_snapshot_age_days),
            StoppedEc2InstancesRule(min_stopped_days=cfg.stopped_ec2_days),
            LogGroupRetentionRule(retention_days=cfg.default_log_retention_days),
            OpenAdminPortsRule(),
            S3PublicAccessRule(),
            S3DefaultEncryptionRule(),
            IamHygieneRule(max_key_age_days=cfg.iam_key_max_age_days),
            RdsPublicAccessRule(),
        ]
    )
