"""Phase 0 verification script: send a test alert to Telegram and/or Slack."""

from __future__ import annotations

import argparse
import os
import sys

import boto3
import requests

from src.common.config import AppConfig, SSMParameterCache

HTTP_TIMEOUT_SECONDS = 10


def send_test_message(
    env: str = "dev",
    region: str = "ap-southeast-1",
    use_ssm: bool = False,
    session: boto3.Session | None = None,
) -> dict[str, bool]:
    """Send a connectivity smoke-test alert to Telegram and/or Slack."""
    results = {"telegram": False, "slack": False}
    token = os.getenv("TELEGRAM_BOT_TOKEN", "").strip()
    chat_id = os.getenv("TELEGRAM_CHAT_ID", "").strip()
    slack_url = os.getenv("SLACK_WEBHOOK_URL", "").strip()

    if use_ssm:
        aws_session = session or boto3.Session(region_name=region)
        cfg = AppConfig(
            environment=env,
            regions=(region,),
            telegram_token_param=f"/cloudshield/{env}/telegram_bot_token",
            telegram_chat_id_param=f"/cloudshield/{env}/telegram_chat_id",
            slack_webhook_param=f"/cloudshield/{env}/slack_webhook_url",
        )
        cache = SSMParameterCache(aws_session, region)
        token = cache.get(cfg.telegram_token_param) or token
        chat_id = cache.get(cfg.telegram_chat_id_param) or chat_id
        slack_url = cache.get(cfg.slack_webhook_param) or slack_url

    message = (
        f"🛡️ <b>CloudShield ChatOps Smoke Test</b>\n"
        f"Environment: <code>{env}</code> | Region: <code>{region}</code>\n"
        f"Status: ✅ Connectivity verified."
    )

    if token and chat_id:
        resp = requests.post(
            f"https://api.telegram.org/bot{token}/sendMessage",
            json={"chat_id": chat_id, "text": message, "parse_mode": "HTML"},
            timeout=HTTP_TIMEOUT_SECONDS,
        )
        resp.raise_for_status()
        results["telegram"] = True

    if slack_url:
        slack_text = f"CloudShield ChatOps Smoke Test ({env} | {region}) - Connectivity verified."
        resp = requests.post(
            slack_url,
            json={"text": slack_text},
            timeout=HTTP_TIMEOUT_SECONDS,
        )
        resp.raise_for_status()
        results["slack"] = True

    return results


def main() -> None:
    parser = argparse.ArgumentParser(description="Verify Telegram/Slack ChatOps connectivity.")
    parser.add_argument("--env", default="dev", choices=["dev", "prod"])
    parser.add_argument("--region", default="ap-southeast-1")
    parser.add_argument(
        "--from-ssm",
        action="store_true",
        help="Read bot token/webhook from AWS SSM Parameter Store SecureString.",
    )
    args = parser.parse_args()

    delivery = send_test_message(env=args.env, region=args.region, use_ssm=args.from_ssm)
    print(f"ChatOps smoke test delivery: {delivery}")
    if not any(delivery.values()):
        print(
            "No channels configured. Set TELEGRAM_BOT_TOKEN & TELEGRAM_CHAT_ID, "
            "SLACK_WEBHOOK_URL, or pass --from-ssm.",
            file=sys.stderr,
        )
        sys.exit(1)


if __name__ == "__main__":
    main()
