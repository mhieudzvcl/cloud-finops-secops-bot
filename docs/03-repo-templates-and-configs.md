# 03 — Cấu trúc Repository & Tham chiếu Kỹ thuật Triển khai Thực tế

Tài liệu này ánh xạ chính xác cây thư mục và các thành phần mã nguồn/IaC đã được triển khai trong repository **`mhieudzvcl/cloud-finops-secops-bot`**.

---

## 1. Cấu trúc thư mục thực tế của Repository

```text
cloud-finops-secops-bot/
├── src/
│   ├── __init__.py
│   ├── cli.py                            # Local read-only scanner CLI (--dry-run, table/json)
│   ├── common/
│   │   ├── models.py                     # Finding, RemediationResult, Category, Severity, FindingStatus
│   │   ├── config.py                     # AppConfig (env) & SSMParameterCache (SecureString)
│   │   ├── observability.py              # AWS Lambda Powertools (Logger, Tracer, EMF Metrics)
│   │   ├── storage.py                    # AuditRepository (DynamoDB + TTL) & ReportStore (S3 JSON/CSV)
│   │   └── notifier.py                   # Telegram HTML, Slack Block Kit & Amazon SNS dispatcher
│   ├── rules/
│   │   ├── base.py                       # Abstract BaseRule (4-layer safety guardrails)
│   │   ├── registry.py                   # RuleRegistry registering all 10 production rules
│   │   ├── finops/
│   │   │   ├── ebs_unattached.py         # FIN-001: Unattached EBS volumes + safe snapshot/cleanup
│   │   │   ├── eip_unused.py             # FIN-002: Unassociated Elastic IPs ($3.60/mo)
│   │   │   ├── old_snapshots.py          # FIN-003: Orphaned EBS snapshots (> 90d, non-AMI)
│   │   │   ├── stopped_ec2.py            # FIN-004: Long-stopped EC2 instances + attached EBS cost
│   │   │   └── log_group_retention.py    # FIN-005: Log groups without retention (exempts prod)
│   │   └── secops/
│   │       ├── sg_open_admin_ports.py    # SEC-001: Open 0.0.0.0/0 & ::/0 admin ports / -1
│   │       ├── s3_public_access.py       # SEC-002: S3 Block Public Access (all 4 flags)
│   │       ├── s3_encryption.py          # SEC-003: S3 Default Encryption (AES256 + Bucket Key)
│   │       ├── iam_hygiene.py            # SEC-004: IAM users without MFA or stale keys (> 90d)
│   │       └── rds_public.py             # SEC-005: PubliclyAccessible RDS instances
│   └── handlers/
│       ├── daily_scanner.py              # Lambda: EventBridge Scheduler daily audit
│       ├── realtime_guard.py             # Lambda: SQS CloudTrail guard (Partial Batch Failures)
│       └── remediator.py                 # Lambda: Scoped write auto-remediator
├── tests/
│   ├── conftest.py                       # Isolated moto fixtures (DynamoDB, S3, dummy credentials)
│   ├── test_finops_rules.py              # Unit tests for FIN-001 .. FIN-005
│   ├── test_secops_rules.py              # Unit tests for SEC-002 .. SEC-005
│   ├── test_sg_open_admin_ports.py       # Unit tests for SEC-001 (IPv4, IPv6, -1, exemptions)
│   ├── test_handlers_and_cli.py          # End-to-end tests for handlers, storage, notifier, CLI
│   └── test_guardrails_and_scripts.py    # Guardrails, Lambda delegation & scripts unit tests
├── terraform/
│   ├── bootstrap/                        # S3 Remote State, GitHub OIDC Roles, AWS Budgets ($1/$5)
│   ├── modules/
│   │   ├── storage/                      # DynamoDB Single-Table + S3 Reports Bucket
│   │   ├── messaging/                    # SQS Queue + DLQ + KMS-encrypted SNS Topic
│   │   ├── lambda/                       # 3 ARM64 Lambdas + ReadOnly & Scoped Write IAM Roles
│   │   ├── triggers/                     # CloudTrail + EventBridge Scheduler & Real-Time Rule
│   │   └── observability/                # CloudWatch Dashboard + DLQ & Lambda Error Alarms
│   └── environments/
│       ├── dev/                          # DRY_RUN=true environment + backend.hcl.example
│       └── prod/                         # DRY_RUN=false environment + backend.hcl.example
├── test-fixtures/                        # Ephemeral demo Terraform stack (open SSH, orphan EBS, logs)
├── scripts/
│   ├── build_lambda.py                   # Cross-platform Linux ARM64 Lambda zip packager
│   ├── test_chatops.py                   # Phase 0 Telegram/Slack/SSM connectivity verifier
│   ├── verify_live_demo.py               # Phase 6 live demo audit & SG revocation verifier
│   ├── deploy.ps1                        # Turnkey PowerShell deploy/destroy helper
│   └── deploy.sh                         # Turnkey Bash deploy/destroy helper
├── .github/workflows/
│   ├── pr-checks.yml                     # Ruff, Bandit, Pytest, Gitleaks, Terraform, Checkov, Infracost
│   └── deploy.yml                        # AWS OIDC deploy (dev auto -> prod manual approval)
├── docs/                                 # Architecture/ADRs, Implementation Guide, Templates, CV Prep
├── DEPLOYMENT.md                         # Complete Phase 0-7 Deployment & Operations Runbook
├── Makefile                              # Local dev/test/lint/build/terraform targets
├── pyproject.toml                        # Packaging, Ruff, Pytest, Coverage, Bandit config
├── .env.example                          # Runtime environment variable template
└── README.md
```

---

## 2. Hợp đồng Plugin Rule Engine (`src/rules/base.py`)

Mọi rule trong `src/rules/finops/` và `src/rules/secops/` đều kế thừa `BaseRule` và dùng chung 4 lớp kiểm tra an toàn trước khi gọi `_execute_remediation()`:

```python
class BaseRule(ABC):
    rule_id: str = ""
    name: str = ""
    category: str = ""
    severity: str = ""
    supports_remediation: bool = False
    is_global: bool = False

    @abstractmethod
    def scan(self, session: boto3.Session, region: str) -> list[Finding]: ...

    def is_exempt(self, finding: Finding) -> bool:
        tags_lower = {k.lower(): str(v).strip() for k, v in finding.tags.items()}
        if tags_lower.get("finops:ignore", "").lower() == "true":
            return True
        if tags_lower.get("finops:protected", "").lower() == "true":
            return True
        return bool(tags_lower.get("secops:approved-exception", ""))
```

Để thêm rule mới (ví dụ `FIN-006` kiểm tra NAT Gateway nhàn rỗi), chỉ cần:
1. Tạo class kế thừa `BaseRule` trong `src/rules/finops/`.
2. Đăng ký vào `build_default_registry()` tại [`src/rules/registry.py`](../src/rules/registry.py).
3. Thêm unit test `@mock_aws` trong `tests/`.

---

## 3. Luồng Ủy quyền Tách Quyền Scanner -> Remediator

* **Scanner Lambdas** (`daily_scanner`, `realtime_guard`) chạy với role `cloudshield-scanner-role-<env>` (chỉ đọc + `lambda:InvokeFunction` tới remediator).
* **Remediator Lambda** (`remediator`) chạy với role `cloudshield-remediator-role-<env>` bị khóa bởi IAM Condition `StringNotEquals: aws:ResourceTag/finops:protected = true`.
* Khi `DRY_RUN=true`, ngay cả khi payload sự kiện gửi `{"dry_run": false}`, hàm `run_remediation()` vẫn giữ nguyên `effective_dry_run = True`.

---

## 4. Biến môi trường & Tham số SSM (`src/common/config.py`)

| Biến / Tham số | Mặc định | Mục đích |
| :--- | :--- | :--- |
| `ENV` | `dev` | Tên môi trường (`dev` / `prod`) |
| `TARGET_REGIONS` | `ap-southeast-1` | Danh sách AWS region cần quét (phân cách dấu phẩy) |
| `DRY_RUN` | `true` | Công tắc an toàn toàn cục (Kill Switch) |
| `REMEDIATION_ALLOWLIST` | `FIN-001,FIN-002,FIN-005,SEC-001,SEC-002,SEC-003` | Danh sách rule được phép auto-remediate |
| `FINDINGS_TABLE` | `cloudshield-findings-<env>` | Bảng DynamoDB lưu audit & summary |
| `REPORTS_BUCKET` | `cloudshield-reports-<env>-<acct>` | S3 Bucket lưu báo cáo JSON/CSV |
| `SSM_TELEGRAM_TOKEN_PARAM` | `/cloudshield/<env>/telegram_bot_token` | SSM `SecureString` chứa Telegram Bot Token |
| `SSM_TELEGRAM_CHAT_ID_PARAM` | `/cloudshield/<env>/telegram_chat_id` | SSM `SecureString` chứa Telegram Chat ID |
| `SSM_SLACK_WEBHOOK_PARAM` | `/cloudshield/<env>/slack_webhook_url` | SSM `SecureString` chứa Slack Incoming Webhook |
