"""Structured logging, X-Ray tracing, and CloudWatch EMF metrics via Lambda Powertools."""

from __future__ import annotations

import os
from collections.abc import Callable
from typing import Any

from aws_lambda_powertools import Logger, Metrics, Tracer
from aws_lambda_powertools.metrics import MetricUnit

SERVICE_NAME = os.getenv("POWERTOOLS_SERVICE_NAME", "cloudshield-finops")
METRICS_NAMESPACE = os.getenv("POWERTOOLS_METRICS_NAMESPACE", "CloudShield/FinOps")


class _NoOpTracer:
    """Fallback tracer used only if aws-xray-sdk is unavailable in minimal local environments."""

    def capture_lambda_handler(self, func: Callable[..., Any]) -> Callable[..., Any]:
        return func

    def capture_method(self, func: Callable[..., Any]) -> Callable[..., Any]:
        return func


def _build_tracer() -> Tracer | _NoOpTracer:
    enabled = bool(os.getenv("_X_AMZN_TRACE_ID"))
    try:
        return Tracer(service=SERVICE_NAME, disabled=not enabled, auto_patch=enabled)
    except ModuleNotFoundError:
        return _NoOpTracer()


logger = Logger(service=SERVICE_NAME)
tracer = _build_tracer()
metrics = Metrics(namespace=METRICS_NAMESPACE, service=SERVICE_NAME)


def record_scan_metrics(findings_count: int, estimated_savings_usd: float) -> None:
    """Emit standard FinOps & SecOps scan metrics to CloudWatch EMF."""
    metrics.add_metric(name="FindingsDetected", unit=MetricUnit.Count, value=findings_count)
    metrics.add_metric(
        name="EstimatedMonthlySavingsUSD",
        unit=MetricUnit.Count,
        value=round(estimated_savings_usd, 2),
    )


def record_remediation_metric(succeeded: bool) -> None:
    """Emit remediation outcome metric."""
    metric_name = "RemediationsSucceeded" if succeeded else "RemediationsFailed"
    metrics.add_metric(name=metric_name, unit=MetricUnit.Count, value=1)
