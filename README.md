# CloudShield FinOps — Serverless AWS Cost Optimization & Security Compliance Bot

[![CI Checks](https://github.com/mhieudzvcl/cloud-finops-secops-bot/actions/workflows/pr-checks.yml/badge.svg)](https://github.com/mhieudzvcl/cloud-finops-secops-bot/actions/workflows/pr-checks.yml)
[![Python 3.12](https://img.shields.io/badge/Python-3.12-3776AB?logo=python&logoColor=white)](https://www.python.org/)
[![Terraform >= 1.9](https://img.shields.io/badge/Terraform-%3E%3D1.9-7B42BC?logo=terraform&logoColor=white)](https://www.terraform.io/)
[![AWS Serverless](https://img.shields.io/badge/AWS-Serverless-FF9900?logo=amazonaws&logoColor=white)](https://aws.amazon.com/serverless/)
[![Tests](https://img.shields.io/badge/Pytest%20%2B%20Moto-93.8%25%20Coverage-2ea44f)](./tests)

> **Event-Driven Serverless FinOps & CSPM/DevSecOps Platform on AWS**  
> Built with **Python 3.12 (`boto3` + AWS Lambda Powertools)**, **Modular Terraform IaC**, **pytest + moto** unit tests, and **GitHub Actions OIDC CI/CD** — designed to operate 24/7 within the **AWS Free Tier (~\$0.00/month)**.

---

## 1. Architecture Overview (Dual-Mode Event-Driven Serverless)

CloudShield runs two parallel workflows so cost waste is audited daily while critical security misconfigurations are remediated in **< 15 seconds**:

1. **Scheduled Daily Audit (`daily_scanner`)**: EventBridge Scheduler (`08:00 GMT+7`) scans all 10 FinOps & SecOps rules across configured regions, saves JSON/CSV reports to S3, writes single-table audit records to DynamoDB, and sends a Telegram/Slack Executive Digest with estimated monthly/annual USD savings.
2. **Real-Time Security Guardrail (`realtime_guard` -> `remediator`)**: AWS CloudTrail captures high-risk API calls (`AuthorizeSecurityGroupIngress`, `PutBucketPublicAccessBlock`, `DeleteBucketPublicAccessBlock`, `DeleteBucketEncryption`, `CreateAccessKey`) -> EventBridge Rule -> **SQS Queue + Dead-Letter Queue (DLQ)** -> Lambda processes with partial-batch failures -> delegates allowlisted fixes to an isolated **Scoped Remediator Lambda** -> sends an immediate ChatOps alert including the calling **Actor ARN**.

```mermaid
flowchart LR
    subgraph Triggers["Dual-Mode Triggers"]
        CRON["EventBridge Scheduler<br/>(Daily 08:00 GMT+7)"]
        CT["AWS CloudTrail -> EventBridge Rule<br/>(Real-Time API Events)"]
    end

    subgraph Core["Processing Engine (AWS Lambda ARM64)"]
        SQS["Amazon SQS Queue<br/>+ Dead-Letter Queue (DLQ)"]
        SCAN["Lambda: Daily Scanner &<br/>Real-Time Guard (ReadOnly IAM Role)"]
        REM["Lambda: Safe Auto-Remediator<br/>(Scoped IAM Role + DRY_RUN Toggle)"]
    end

    subgraph Storage["State, Audit & Observability"]
        DDB[("DynamoDB Single-Table<br/>Findings & Audit Trail + 90d TTL")]
        S3[("S3 Bucket<br/>Daily JSON & CSV Reports")]
        CW["CloudWatch Logs, EMF Metrics<br/>Dashboard, Alarms + X-Ray"]
    end

    subgraph Notify["ChatOps & Alerting"]
        SNS["Amazon SNS"]
        CHAT["Telegram HTML &<br/>Slack Block Kit"]
    end

    CRON --> SCAN
    CT --> SQS --> SCAN
    SCAN --> DDB & S3 & CW
    SCAN -->|"Allowlisted & Non-Exempt"| REM
    REM -->|"Audit Outcome"| DDB
    SCAN & REM --> SNS --> CHAT
    SQS -.->|"After 3 Retries"| DLQ["SQS DLQ -> CloudWatch Alarm"]
```

---

## 2. Implemented Compliance & Cost Rules (5 FinOps + 5 SecOps)

| Rule ID | Category | Detection Scope | Estimated Savings / Risk | Auto-Remediation |
| :--- | :--- | :--- | :--- | :--- |
| `FIN-001` | FinOps | Unattached EBS volumes (`status=available` > 7d) | \$0.08–\$0.125 / GB / month | Safety backup snapshot (+ delete only if `auto-clean=true`) |
| `FIN-002` | FinOps | Unassociated Elastic IPs | \$3.60 / IP / month | Release EIP (respects `finops:ignore=true`) |
| `FIN-003` | FinOps | Orphaned EBS snapshots (> 90d, not linked to AMI) | \$0.05 / GB / month | Alert + deletion recommendation |
| `FIN-004` | FinOps | Long-stopped EC2 instances (> 30d) | Exact attached EBS cost | Alert owner via `Owner` tag |
| `FIN-005` | FinOps | CloudWatch Log Groups with `Never Expire` | ~40–70% long-term log cost | Set 30-day retention (auto-exempts `env=prod`) |
| `SEC-001` | SecOps | Security Groups exposing ports `22, 3389, 3306, 5432` or `-1` to `0.0.0.0/0` / `::/0` | Critical | **Real-time** `RevokeSecurityGroupIngress` (preserves private CIDRs) |
| `SEC-002` | SecOps | S3 buckets with any Block Public Access flag disabled | Critical | **Real-time** `PutPublicAccessBlock` (all 4 flags) |
| `SEC-003` | SecOps | S3 buckets missing default server-side encryption | High | **Real-time** `PutBucketEncryption` (`AES256` + Bucket Key) |
| `SEC-004` | SecOps | IAM users without MFA or active Access Keys > 90d | High | Alert only (avoids breaking active workloads) |
| `SEC-005` | SecOps | RDS DB instances with `PubliclyAccessible = true` | Critical | Immediate critical alert |

---

## 3. Production Safety Guardrails

1. **Strict IAM Role Separation (Least Privilege)**:
   - `cloudshield-scanner-role-*`: **Read-only** permissions across EC2, S3, IAM, Logs, RDS — cannot mutate or delete any workload resource.
   - `cloudshield-remediator-role-*`: Scoped exclusively to remediation APIs with IAM condition `StringNotEquals: aws:ResourceTag/finops:protected = true`.
2. **Global `DRY_RUN` Toggle**: Enabled by default (`DRY_RUN=true` in `dev`). Even event payloads cannot downgrade a global `DRY_RUN=true` lock.
3. **Tag-Based Exemptions**: Resources tagged `finops:ignore=true`, `finops:protected=true`, or `secops:approved-exception=<ticket-id>` are recorded as `EXEMPTED` and never modified.
4. **SSM Parameter Store Secrets & Audit Trail**: Telegram/Slack credentials are loaded from KMS-encrypted SSM `SecureString` parameters (cold-start cached), and every finding/remediation is logged to DynamoDB with 90-day TTL.

---

## 4. Repository Structure

```text
cloud-finops-secops-bot/
├── src/
│   ├── common/                   # Models, AppConfig + SSM cache, DynamoDB/S3 storage, ChatOps notifier, Powertools
│   ├── rules/
│   │   ├── base.py               # Abstract BaseRule with 4-layer safety guardrails
│   │   ├── registry.py           # Central plugin registry (all 10 rules)
│   │   ├── finops/               # FIN-001 .. FIN-005
│   │   └── secops/               # SEC-001 .. SEC-005
│   ├── handlers/                 # Lambda entrypoints: daily_scanner, realtime_guard, remediator
│   └── cli.py                    # Local read-only scanner CLI (--dry-run)
├── tests/                        # Comprehensive pytest + moto unit test suite (>= 85% coverage)
├── terraform/
│   ├── modules/                  # storage, messaging, lambda, triggers, observability
│   └── environments/             # Isolated dev (DRY_RUN=true) and prod (DRY_RUN=false) stacks
├── test-fixtures/                # Ephemeral Terraform demo stack (open SSH SG, orphan EBS, infinite logs)
├── scripts/
│   └── build_lambda.py           # Reproducible Lambda deployment zip builder
├── .github/workflows/
│   ├── pr-checks.yml             # Ruff, Bandit, Gitleaks, pytest+moto, Terraform validate, Checkov, Infracost
│   └── deploy.yml                # AWS OIDC deploy (dev auto -> prod manual approval)
└── docs/                         # Architecture/ADRs, Implementation Guide, Templates, CV & Interview Prep
```

---

## 5. Quick Start

### Local Development & Unit Tests (No AWS Credentials Required)

```bash
python -m venv .venv
# Linux/macOS: source .venv/bin/activate
# Windows PowerShell: .\.venv\Scripts\Activate.ps1

pip install -e ".[dev]"

# Run unit tests with moto + coverage gate (>= 85%)
pytest --cov=src --cov-report=term-missing --cov-fail-under=85

# Run linting, formatting, and SAST checks
ruff check src tests scripts
ruff format --check src tests scripts
bandit -r src/ -c pyproject.toml
```

### Run Local Read-Only AWS Audit CLI

```bash
python -m src.cli --dry-run --regions ap-southeast-1 --format table
python -m src.cli --dry-run --category FINOPS --format json --output finops-report.json
```

### Build Lambda Package & Deploy with Terraform

```bash
# 1. Build Lambda deployment zip
python scripts/build_lambda.py --output dist/cloudshield-lambda.zip

# 2. Store ChatOps secrets in AWS SSM Parameter Store (SecureString)
aws ssm put-parameter --name /cloudshield/dev/telegram_bot_token --type SecureString --value "<BOT_TOKEN>"
aws ssm put-parameter --name /cloudshield/dev/telegram_chat_id --type SecureString --value "<CHAT_ID>"

# 3. Provision dev environment
cd terraform/environments/dev
terraform init
terraform plan -var="lambda_zip_path=../../../dist/cloudshield-lambda.zip"
terraform apply -var="lambda_zip_path=../../../dist/cloudshield-lambda.zip"
```

### Live Demo Verification with Ephemeral `test-fixtures/`

```bash
cd test-fixtures
terraform init
terraform apply -auto-approve
# Observe real-time SEC-001 port 22 revocation (< 15s) in Telegram/Slack & DynamoDB, then destroy immediately:
terraform destroy -auto-approve
```

---

## 6. Documentation & Deployment Runbook

1. [Deployment & Implementation Runbook (`DEPLOYMENT.md`)](./DEPLOYMENT.md) — Full Phase 0–7 implementation status, AWS Bootstrap/OIDC/Budgets setup, ARM64 Lambda packaging, live demo verification, and DLQ incident runbook.
2. [Architecture, Safety Guardrails & ADRs](./docs/01-architecture-and-adr.md)
3. [Step-by-Step Implementation Guide](./docs/02-implementation-guide.md)
4. [Repository Templates & Reference Configs](./docs/03-repo-templates-and-configs.md)
5. [CV Highlights, Demo Script & Interview Prep](./docs/04-cv-and-interview-prep.md)
