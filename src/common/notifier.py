"""ChatOps report formatters and multi-channel notifier (SNS, Telegram, Slack)."""

from __future__ import annotations

import html
import json
from typing import Any

import boto3
import requests

from src.common.config import AppConfig, SSMParameterCache
from src.common.models import Category, Finding, FindingStatus, RemediationResult, Severity
from src.common.observability import logger

HTTP_TIMEOUT_SECONDS = 10


def format_daily_telegram_html(
    findings: list[Finding],
    results: list[RemediationResult],
    regions: tuple[str, ...],
    run_date: str,
    dry_run: bool = True,
) -> str:
    """Format a rich Telegram HTML daily executive digest."""
    result_map = {(r.rule_id, r.resource_id): r for r in results}
    finops_findings = [f for f in findings if f.category == Category.FINOPS.value]
    secops_findings = [f for f in findings if f.category == Category.SECOPS.value]
    critical_secops = [f for f in secops_findings if f.severity == Severity.CRITICAL.value]
    remediated_count = sum(1 for r in results if r.status == FindingStatus.REMEDIATED.value)
    monthly_savings = sum(f.estimated_monthly_savings_usd for f in finops_findings)
    annual_savings = monthly_savings * 12

    mode_badge = "DRY-RUN" if dry_run else "ACTIVE"
    region_list = ", ".join(regions)

    lines = [
        f"🛡️ <b>CloudShield Daily Report ({html.escape(run_date)} | {html.escape(region_list)})</b>",
        f"⚙️ Mode: <code>{mode_badge}</code>",
        "",
        f"🔴 <b>Critical SecOps:</b> {len(critical_secops)} "
        f"(Total SecOps: {len(secops_findings)} | Auto-remediated: {remediated_count})",
        f"🟡 <b>FinOps Waste Found:</b> {len(finops_findings)} resources — "
        f"<b>Est. Savings: ${monthly_savings:,.2f}/month (${annual_savings:,.2f}/year)</b>",
    ]

    if findings:
        lines.append("")
        lines.append("<b>Findings Breakdown:</b>")
        for finding in findings[:25]:
            rem = result_map.get((finding.rule_id, finding.resource_id))
            status = rem.status if rem else finding.status
            savings_str = (
                f" (${finding.estimated_monthly_savings_usd:,.2f}/mo)"
                if finding.estimated_monthly_savings_usd > 0
                else ""
            )
            actor_str = (
                f" | Actor: <code>{html.escape(finding.actor_arn)}</code>"
                if finding.actor_arn
                else ""
            )
            lines.append(
                f"• <b>[{html.escape(finding.rule_id)}]</b> "
                f"<code>{html.escape(finding.resource_id)}</code> "
                f"[{html.escape(status)}]{savings_str}{actor_str}\n"
                f"  {html.escape(finding.description)}"
            )
        if len(findings) > 25:
            lines.append(f"<i>... and {len(findings) - 25} more findings in the S3 report.</i>")
    else:
        lines.append("")
        lines.append("✅ No FinOps waste or SecOps misconfigurations detected.")

    return "\n".join(lines)


def format_realtime_telegram_html(finding: Finding, result: RemediationResult | None = None) -> str:
    """Format an immediate Telegram HTML alert for real-time CloudTrail security events."""
    status = result.status if result else finding.status
    actor = finding.actor_arn or "Unknown"
    action_line = (
        f"🔧 <b>Action:</b> {html.escape(result.message)}"
        if result
        else "🔧 <b>Action:</b> Alerting only"
    )
    return "\n".join(
        [
            f"🚨 <b>CloudShield Real-Time Security Alert [{html.escape(finding.severity)}]</b>",
            f"• <b>Rule:</b> <code>{html.escape(finding.rule_id)}</code>",
            f"• <b>Resource:</b> <code>{html.escape(finding.resource_id)}</code> "
            f"({html.escape(finding.region)})",
            f"• <b>Status:</b> <code>{html.escape(status)}</code>",
            f"• <b>Actor:</b> <code>{html.escape(actor)}</code>",
            f"• <b>Details:</b> {html.escape(finding.description)}",
            action_line,
        ]
    )


def format_daily_slack_blocks(
    findings: list[Finding],
    results: list[RemediationResult],
    regions: tuple[str, ...],
    run_date: str,
    dry_run: bool = True,
) -> dict[str, Any]:
    """Format a Slack Block Kit payload for the daily executive digest."""
    result_map = {(r.rule_id, r.resource_id): r for r in results}
    finops_findings = [f for f in findings if f.category == Category.FINOPS.value]
    secops_findings = [f for f in findings if f.category == Category.SECOPS.value]
    monthly_savings = sum(f.estimated_monthly_savings_usd for f in finops_findings)
    remediated_count = sum(1 for r in results if r.status == FindingStatus.REMEDIATED.value)

    blocks: list[dict[str, Any]] = [
        {
            "type": "header",
            "text": {
                "type": "plain_text",
                "text": f"CloudShield Daily Report ({run_date})",
            },
        },
        {
            "type": "section",
            "fields": [
                {"type": "mrkdwn", "text": f"*Regions:*\n`{', '.join(regions)}`"},
                {"type": "mrkdwn", "text": f"*Mode:*\n`{'DRY-RUN' if dry_run else 'ACTIVE'}`"},
                {
                    "type": "mrkdwn",
                    "text": f"*SecOps Findings:*\n{len(secops_findings)} "
                    f"(Remediated: {remediated_count})",
                },
                {
                    "type": "mrkdwn",
                    "text": f"*FinOps Savings:*\n${monthly_savings:,.2f}/mo "
                    f"(${monthly_savings * 12:,.2f}/yr)",
                },
            ],
        },
        {"type": "divider"},
    ]

    for finding in findings[:15]:
        rem = result_map.get((finding.rule_id, finding.resource_id))
        status = rem.status if rem else finding.status
        blocks.append(
            {
                "type": "section",
                "text": {
                    "type": "mrkdwn",
                    "text": f"*[{finding.rule_id}]* `{finding.resource_id}` — `{status}`\n"
                    f"{finding.description}",
                },
            }
        )

    if not findings:
        blocks.append(
            {
                "type": "section",
                "text": {
                    "type": "mrkdwn",
                    "text": "No FinOps waste or SecOps misconfigurations detected.",
                },
            }
        )

    return {"blocks": blocks}


def format_realtime_slack_blocks(
    finding: Finding,
    result: RemediationResult | None = None,
) -> dict[str, Any]:
    """Format a Slack Block Kit payload for real-time CloudTrail alerts."""
    status = result.status if result else finding.status
    return {
        "blocks": [
            {
                "type": "header",
                "text": {
                    "type": "plain_text",
                    "text": f"Real-Time Security Alert [{finding.severity}] - {finding.rule_id}",
                },
            },
            {
                "type": "section",
                "fields": [
                    {"type": "mrkdwn", "text": f"*Resource:*\n`{finding.resource_id}`"},
                    {"type": "mrkdwn", "text": f"*Region:*\n`{finding.region}`"},
                    {"type": "mrkdwn", "text": f"*Status:*\n`{status}`"},
                    {"type": "mrkdwn", "text": f"*Actor:*\n`{finding.actor_arn or 'Unknown'}`"},
                ],
            },
            {
                "type": "section",
                "text": {
                    "type": "mrkdwn",
                    "text": f"*Details:* {finding.description}\n"
                    f"*Action:* {result.message if result else 'Alert only'}",
                },
            },
        ]
    }


class Notifier:
    """Dispatches notifications to SNS, Telegram, and Slack using SSM-backed credentials."""

    def __init__(
        self,
        session: boto3.Session,
        config: AppConfig,
        ssm_cache: SSMParameterCache | None = None,
    ) -> None:
        primary_region = config.regions[0]
        self._config = config
        self._sns = session.client("sns", region_name=primary_region)
        self._ssm_cache = ssm_cache or SSMParameterCache(session, primary_region)

    def send_daily_digest(
        self,
        findings: list[Finding],
        results: list[RemediationResult],
        run_date: str,
    ) -> dict[str, bool]:
        """Deliver the daily digest to all configured notification channels."""
        telegram_msg = format_daily_telegram_html(
            findings=findings,
            results=results,
            regions=self._config.regions,
            run_date=run_date,
            dry_run=self._config.dry_run,
        )
        slack_payload = format_daily_slack_blocks(
            findings=findings,
            results=results,
            regions=self._config.regions,
            run_date=run_date,
            dry_run=self._config.dry_run,
        )
        subject = f"CloudShield Daily Report ({run_date}) - {len(findings)} findings"
        return self._dispatch(subject, telegram_msg, slack_payload)

    def send_realtime_alert(
        self,
        finding: Finding,
        result: RemediationResult | None = None,
    ) -> dict[str, bool]:
        """Deliver an immediate real-time alert to all configured channels."""
        telegram_msg = format_realtime_telegram_html(finding, result)
        slack_payload = format_realtime_slack_blocks(finding, result)
        subject = f"[CRITICAL] CloudShield {finding.rule_id} on {finding.resource_id}"
        return self._dispatch(subject, telegram_msg, slack_payload)

    def _dispatch(
        self,
        subject: str,
        telegram_html: str,
        slack_payload: dict[str, Any],
    ) -> dict[str, bool]:
        delivery = {"sns": False, "telegram": False, "slack": False}

        if self._config.sns_topic_arn:
            try:
                self._sns.publish(
                    TopicArn=self._config.sns_topic_arn,
                    Subject=subject[:100],
                    Message=json.dumps(
                        {"subject": subject, "text": telegram_html, "slack": slack_payload}
                    ),
                )
                delivery["sns"] = True
            except Exception as exc:  # noqa: BLE001
                logger.warning("Failed to publish notification to SNS", extra={"error": str(exc)})

        token = self._ssm_cache.get(self._config.telegram_token_param)
        chat_id = self._ssm_cache.get(self._config.telegram_chat_id_param)
        if token and chat_id:
            try:
                resp = requests.post(
                    f"https://api.telegram.org/bot{token}/sendMessage",
                    json={
                        "chat_id": chat_id,
                        "text": telegram_html,
                        "parse_mode": "HTML",
                        "disable_web_page_preview": True,
                    },
                    timeout=HTTP_TIMEOUT_SECONDS,
                )
                resp.raise_for_status()
                delivery["telegram"] = True
            except Exception as exc:  # noqa: BLE001
                logger.warning("Failed to deliver Telegram message", extra={"error": str(exc)})

        slack_webhook = self._ssm_cache.get(self._config.slack_webhook_param)
        if slack_webhook:
            try:
                resp = requests.post(
                    slack_webhook,
                    json=slack_payload,
                    timeout=HTTP_TIMEOUT_SECONDS,
                )
                resp.raise_for_status()
                delivery["slack"] = True
            except Exception as exc:  # noqa: BLE001
                logger.warning("Failed to deliver Slack message", extra={"error": str(exc)})

        return delivery
