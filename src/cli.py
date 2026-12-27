"""Local CLI for running read-only FinOps & SecOps audits against AWS or mocked accounts."""

from __future__ import annotations

import argparse
import json
import sys
from collections.abc import Sequence
from pathlib import Path

import boto3

from src.common.config import AppConfig
from src.common.models import Finding
from src.rules.registry import build_default_registry


def parse_args(argv: Sequence[str] | None = None) -> argparse.Namespace:
    """Parse command-line options for the CloudShield local scanner."""
    parser = argparse.ArgumentParser(
        prog="cloudshield",
        description="CloudShield FinOps & SecOps AWS compliance scanner (read-only CLI).",
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        default=True,
        help="Run in read-only dry-run mode without modifying AWS resources (default: true).",
    )
    parser.add_argument(
        "--regions",
        default=None,
        help="Comma-separated AWS regions to scan (e.g. ap-southeast-1,us-east-1).",
    )
    parser.add_argument(
        "--rules",
        default=None,
        help="Comma-separated rule IDs to run (e.g. SEC-001,FIN-001).",
    )
    parser.add_argument(
        "--category",
        choices=["FINOPS", "SECOPS"],
        default=None,
        help="Filter rules by category.",
    )
    parser.add_argument(
        "--format",
        choices=["table", "json"],
        default="table",
        help="Output format (default: table).",
    )
    parser.add_argument(
        "--output",
        default=None,
        help="Optional file path to write JSON findings report.",
    )
    return parser.parse_args(argv)


def format_findings_table(findings: list[Finding]) -> str:
    """Render findings as an aligned plaintext table with estimated savings summary."""
    if not findings:
        return "No FinOps waste or SecOps misconfigurations detected."

    headers = ("RULE", "CATEGORY", "SEVERITY", "REGION", "RESOURCE", "SAVINGS/MO", "DESCRIPTION")
    rows = [
        (
            f.rule_id,
            f.category,
            f.severity,
            f.region,
            f.resource_id,
            f"${f.estimated_monthly_savings_usd:,.2f}",
            f.description,
        )
        for f in findings
    ]
    widths = [max(len(headers[i]), *(len(row[i]) for row in rows)) for i in range(len(headers) - 1)]

    def _fmt_row(values: tuple[str, ...]) -> str:
        cols = [values[i].ljust(widths[i]) for i in range(len(widths))]
        cols.append(values[-1])
        return " | ".join(cols)

    total_savings = sum(f.estimated_monthly_savings_usd for f in findings)
    lines = [
        _fmt_row(headers),
        "-" * (sum(widths) + 3 * len(widths) + 20),
        *(_fmt_row(row) for row in rows),
        "",
        f"Total findings: {len(findings)} | "
        f"Estimated savings: ${total_savings:,.2f}/month (${total_savings * 12:,.2f}/year)",
    ]
    return "\n".join(lines)


def run_cli(
    argv: Sequence[str] | None = None,
    session: boto3.Session | None = None,
) -> int:
    """Execute the CLI scan and print formatted results."""
    args = parse_args(argv)
    config = AppConfig.from_env()
    regions = (
        tuple(r.strip() for r in args.regions.split(",") if r.strip())
        if args.regions
        else config.regions
    )
    rule_ids = [r.strip() for r in args.rules.split(",") if r.strip()] if args.rules else None

    aws_session = session or boto3.Session()
    registry = build_default_registry(config)
    selected_rules = registry.filter(rule_ids=rule_ids, category=args.category)

    findings: list[Finding] = []
    executed_global: set[str] = set()

    for region in regions:
        for rule in selected_rules:
            if rule.is_global:
                if rule.rule_id in executed_global:
                    continue
                executed_global.add(rule.rule_id)
            findings.extend(rule.scan(aws_session, region))

    payload = {
        "regions": list(regions),
        "dry_run": bool(args.dry_run),
        "total_findings": len(findings),
        "estimated_monthly_savings_usd": round(
            sum(f.estimated_monthly_savings_usd for f in findings), 2
        ),
        "findings": [f.to_dict() for f in findings],
    }

    if args.output:
        Path(args.output).write_text(json.dumps(payload, indent=2), encoding="utf-8")

    if args.format == "json":
        print(json.dumps(payload, indent=2))
    else:
        print(format_findings_table(findings))

    return 0


def main() -> None:
    sys.exit(run_cli())


if __name__ == "__main__":
    main()
