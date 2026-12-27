# CloudShield FinOps & SecOps — Hồ sơ Triển khai & Vận hành (Deployment Runbook)

Tài liệu này ghi nhận **toàn bộ trạng thái triển khai đầy đủ (Phase 0 -> Phase 7)**, kết quả kiểm chứng chất lượng (Python, IaC, CI/CD) và hướng dẫn từng bước để triển khai thực tế, demo live và vận hành hệ thống **CloudShield FinOps & SecOps Bot** trên AWS ở mức chi phí **~\$0.00/tháng (AWS Free Tier)**.

---

## 1. Bảng Tổng hợp Hoàn thiện Toàn Dự án (Phase 0 – Phase 7)

| Phase | Hạng mục triển khai | Thành phần / Mã nguồn | Trạng thái |
| :--- | :--- | :--- | :--- |
| **Phase 0** | AWS Bootstrap (S3 Remote State, GitHub OIDC Dev/Prod, AWS Budgets \$1/\$5) & ChatOps Smoke Test | `terraform/bootstrap/`, `scripts/test_chatops.py` | Hoàn tất & Validated |
| **Phase 1** | Plugin Rule Engine (`BaseRule`, `RuleRegistry`) + 10 Rules (5 FinOps + 5 SecOps) + Local CLI | `src/common/`, `src/rules/finops/`, `src/rules/secops/`, `src/cli.py` | Hoàn tất & Verified |
| **Phase 2** | Unit Test toàn diện với `pytest` + `moto` (Mock EC2, S3, IAM, Logs, RDS, DynamoDB, SSM, SNS, SQS) | `tests/` (23 test cases, coverage **93.82%**) | Hoàn tất & Passed |
| **Phase 3** | Hạ tầng Serverless 100% Modular Terraform (`dev` & `prod`) + ARM64 Lambda Builder | `terraform/modules/{storage,messaging,lambda,triggers,observability}`, `terraform/environments/{dev,prod}`, `scripts/build_lambda.py` | Hoàn tất & Validated |
| **Phase 4** | DevSecOps CI/CD Pipeline (Ruff, Bandit, Gitleaks, Pytest, Terraform, Checkov, Infracost, AWS OIDC) | `.github/workflows/pr-checks.yml`, `.github/workflows/deploy.yml` | Hoàn tất & Green CI |
| **Phase 5** | ChatOps Alerting & Báo cáo (Telegram HTML, Slack Block Kit, SNS, S3 JSON/CSV, DynamoDB Audit TTL) | `src/common/notifier.py`, `src/common/storage.py` | Hoàn tất & Verified |
| **Phase 6** | Kiểm thử Live an toàn với `test-fixtures/` + Script đối soát & triển khai tự động | `test-fixtures/`, `scripts/verify_live_demo.py`, `scripts/deploy.ps1`, `scripts/deploy.sh` | Hoàn tất & Validated |
| **Phase 7** | CloudWatch Dashboard, DLQ/Lambda Alarms, AWS X-Ray Active Tracing & Runbook vận hành | `terraform/modules/observability/`, `DEPLOYMENT.md`, `README.md` | Hoàn tất |

---

## 2. Bản đồ 10 Rules & Cơ chế Bảo vệ (Safety Guardrails)

| Rule ID | File nguồn | Ngưỡng mặc định | Hành động Auto-Remediation | Guardrail bảo vệ |
| :--- | :--- | :--- | :--- | :--- |
| `FIN-001` | `src/rules/finops/ebs_unattached.py` | `available` >= 7 ngày | Tạo safety snapshot; chỉ xóa volume khi có tag `auto-clean=true` | `DRY_RUN`, allowlist, tag exemption, IAM `finops:protected` |
| `FIN-002` | `src/rules/finops/eip_unused.py` | Không có `AssociationId` | `ec2:ReleaseAddress` | `DRY_RUN`, allowlist, tag exemption, IAM `finops:protected` |
| `FIN-003` | `src/rules/finops/old_snapshots.py` | > 90 ngày, không gắn AMI | Alert-only (không tự xóa) | Read-only |
| `FIN-004` | `src/rules/finops/stopped_ec2.py` | `stopped` >= 30 ngày | Alert-only kèm tag `Owner` và chi phí EBS | Read-only |
| `FIN-005` | `src/rules/finops/log_group_retention.py` | `retentionInDays = None` | `logs:PutRetentionPolicy(30 ngày)` | Tự động bỏ qua log group có tag `env=prod` / `environment=prod` |
| `SEC-001` | `src/rules/secops/sg_open_admin_ports.py` | `0.0.0.0/0` hoặc `::/0` cổng `22,3389,3306,5432,-1` | **Real-time** `ec2:RevokeSecurityGroupIngress` (giữ nguyên CIDR nội bộ) | `DRY_RUN`, allowlist, tag exemption, IAM `finops:protected` |
| `SEC-002` | `src/rules/secops/s3_public_access.py` | Thiếu bất kỳ cờ nào trong 4 cờ Public Access Block | **Real-time** `s3:PutPublicAccessBlock` (bật đủ 4 cờ) | `DRY_RUN`, allowlist, tag exemption |
| `SEC-003` | `src/rules/secops/s3_encryption.py` | Chưa có Default Encryption | **Real-time** `s3:PutBucketEncryption` (`AES256` + Bucket Key) | `DRY_RUN`, allowlist, tag exemption |
| `SEC-004` | `src/rules/secops/iam_hygiene.py` | Không MFA hoặc Access Key > 90 ngày | Alert-only (mức `HIGH`, tránh gián đoạn dịch vụ) | Read-only |
| `SEC-005` | `src/rules/secops/rds_public.py` | `PubliclyAccessible = true` | Alert tức thì mức `CRITICAL` | Read-only |

---

## 3. Quy trình Triển khai Thực tế lên AWS (Step-by-Step)

### Bước 1: Chuẩn bị môi trường & AWS Bootstrap (Phase 0)

1. Kiểm tra đăng nhập AWS CLI và cài đặt Python dependencies:
   ```powershell
   aws sts get-caller-identity
   python -m venv .venv
   .\.venv\Scripts\Activate.ps1
   pip install -e ".[dev]"
   ```
2. Triển khai stack `terraform/bootstrap/` (tạo S3 Remote State bucket, GitHub Actions OIDC Provider + Role `dev`/`prod`, và AWS Budget cảnh báo ở \$1 & \$5):
   ```powershell
   Copy-Item terraform\bootstrap\terraform.tfvars.example terraform\bootstrap\terraform.tfvars
   # Cập nhật budget_alert_email và github_repository trong terraform.tfvars
   .\scripts\deploy.ps1 -Target bootstrap -Action apply
   ```
3. Lưu thông tin ChatOps vào **AWS SSM Parameter Store (`SecureString`)** (không bao giờ lưu plaintext vào Terraform env):
   ```powershell
   aws ssm put-parameter --region ap-southeast-1 --name "/cloudshield/dev/telegram_bot_token" --type SecureString --value "<TELEGRAM_BOT_TOKEN>" --overwrite
   aws ssm put-parameter --region ap-southeast-1 --name "/cloudshield/dev/telegram_chat_id" --type SecureString --value "<TELEGRAM_CHAT_ID>" --overwrite
   # Tùy chọn Slack Webhook:
   aws ssm put-parameter --region ap-southeast-1 --name "/cloudshield/dev/slack_webhook_url" --type SecureString --value "<SLACK_WEBHOOK_URL>" --overwrite
   ```
4. Nghiệm thu kết nối ChatOps từ SSM:
   ```powershell
   python scripts/test_chatops.py --env dev --region ap-southeast-1 --from-ssm
   ```

### Bước 2: Kiểm thử Local & Quét thử Read-Only (Phase 1 & 2)

```powershell
# Chạy toàn bộ test suite mock AWS bằng moto (yêu cầu >= 85% coverage)
pytest --cov=src --cov-report=term-missing --cov-fail-under=85

# Kiểm tra lint, format và bảo mật SAST
ruff check src tests scripts
ruff format --check src tests scripts
bandit -r src/ -c pyproject.toml

# Chạy CLI quét chỉ đọc tài khoản AWS thật ở chế độ DRY_RUN
python -m src.cli --dry-run --regions ap-southeast-1 --format table
```

### Bước 3: Build Gói Lambda ARM64 & Deploy Môi trường `dev` (Phase 3)

`scripts/build_lambda.py` mặc định đóng gói wheel Linux ARM64 (`manylinux2014_aarch64`, Python 3.12) để tương thích trực tiếp với AWS Lambda Graviton2 kể cả khi build từ Windows/macOS.

```powershell
# 1. Build gói Lambda zip
python scripts/build_lambda.py --output dist/cloudshield-lambda.zip

# 2. Deploy môi trường dev (DRY_RUN=true an toàn mặc định)
.\scripts\deploy.ps1 -Target dev -Action plan
.\scripts\deploy.ps1 -Target dev -Action apply
```

> Trên Linux/macOS dùng lệnh tương đương:
> ```bash
> ./scripts/deploy.sh dev plan
> ./scripts/deploy.sh dev apply
> ```

### Bước 4: Kích hoạt CI/CD Tự động trên GitHub Actions (Phase 4)

Trong GitHub Repository -> **Settings -> Secrets and variables -> Actions**:
1. Tạo **Repository Variables** (lấy từ output của `terraform/bootstrap/`):
   - `TF_STATE_BUCKET` = `<tfstate_bucket_name>`
   - `AWS_OIDC_ROLE_DEV` = `<github_oidc_role_dev_arn>`
   - `AWS_OIDC_ROLE_PROD` = `<github_oidc_role_prod_arn>`
2. Tạo **Repository Secret** (tùy chọn để hiện ước tính \$0.00/tháng trên PR):
   - `INFRACOST_API_KEY`
3. Tạo **GitHub Environments**: `dev` (tự động deploy khi merge `main`) và `production` (bật **Required reviewers** cho Manual Approval).

### Bước 5: Kiểm thử Live An toàn với `test-fixtures/` (Phase 6)

1. Bật tạm `dry_run = false` ở `dev` (hoặc kiểm thử trên môi trường đã kích hoạt active remediation) rồi dựng 3 tài nguyên lỗi có chủ đích trong 5 phút:
   ```powershell
   .\scripts\deploy.ps1 -Target fixtures -Action apply -AutoApprove
   ```
2. Chờ **5–15 giây** để CloudTrail -> EventBridge -> SQS -> `realtime-guard` -> `remediator` tự động thu hồi rule SSH port 22 và gửi cảnh báo đỏ kèm `actor_arn` về Telegram/Slack.
3. Chạy script đối soát tự động để xác nhận Security Group đã đóng port 22 và DynamoDB đã ghi nhận bản ghi kiểm toán:
   ```powershell
   $sgId = terraform -chdir=test-fixtures output -raw demo_security_group_id
   python scripts/verify_live_demo.py --region ap-southeast-1 --sg-id $sgId --findings-table cloudshield-findings-dev
   ```
4. Kích hoạt thủ công Daily Scanner để nhận Daily FinOps Report (EBS 10GB + Log Group retention):
   ```powershell
   aws lambda invoke --region ap-southeast-1 --function-name cloudshield-daily-scanner-dev --payload "{}" dist/daily-output.json
   ```
5. **Hủy ngay** toàn bộ tài nguyên demo sau khi quay video / chụp ảnh chứng cứ:
   ```powershell
   .\scripts\deploy.ps1 -Target fixtures -Action destroy -AutoApprove
   ```

### Bước 6: Promote lên Production & Vận hành (Phase 7)

1. Nạp SSM Parameter Store cho `prod` (`/cloudshield/prod/telegram_bot_token`, `/cloudshield/prod/telegram_chat_id`).
2. Triển khai môi trường `prod` (`dry_run = false`, PITR bật, reserved concurrency = 10) qua GitHub Actions Manual Approval hoặc:
   ```powershell
   .\scripts\deploy.ps1 -Target prod -Action apply
   ```
3. Kiểm tra sau 48 giờ:
   - **CloudWatch Dashboard:** `cloudshield-overview-prod` (Findings, Savings USD, Lambda P95, SQS DLQ).
   - **AWS X-Ray Service Map:** Xác nhận trace End-to-End từ EventBridge/SQS -> Scanner -> Remediator -> DynamoDB/S3.
   - **AWS Cost Explorer:** Xác nhận chi phí ở mức **\$0.00/tháng**.

---

## 4. Quy trình Xử lý Sự cố (Operational Runbook)

### Khi có Alarm `cloudshield-dlq-messages-<env>` (Message rơi vào SQS DLQ)
1. Mở AWS Console -> SQS -> `cloudshield-events-dlq-<env>` -> **Poll for messages** để xem payload CloudTrail lỗi.
2. Tra cứu log tương ứng trong CloudWatch Log Group `/aws/lambda/cloudshield-realtime-guard-<env>` theo `message_id` / `correlation_id` hoặc AWS X-Ray Trace.
3. Sửa lỗi, chạy `pytest` + push bản vá lên `main` để CI/CD deploy.
4. Thực hiện **SQS DLQ Redrive** đẩy lại các message từ DLQ về `cloudshield-events-<env>` để xử lý bù không sót sự kiện.

### Khi cần tạm dừng Auto-Remediation khẩn cấp (Kill Switch)
Cập nhật biến môi trường `DRY_RUN=true` trực tiếp trên Lambda `cloudshield-remediator-<env>` (hoặc set `dry_run = true` trong Terraform) — mọi yêu cầu sửa đổi sẽ lập tức chuyển sang trạng thái `DRY_RUN` an toàn.

---

## 5. Nhật ký Kiểm chứng Thực tế (Verification Log)

- **Python Unit Tests (`pytest` + `moto`):** 23/23 tests Passed, coverage **93.82%** (vượt ngưỡng 85%).
- **Lint & Format (`ruff`):** 0 lỗi trên `src/`, `tests/`, `scripts/`.
- **SAST (`bandit`):** 0 cảnh báo Low/Medium/High.
- **Secret Scanning (`gitleaks`):** 0 secrets bị rò rỉ.
- **Terraform IaC (`terraform fmt` + `validate`):** Valid 100% trên cả 4 stack (`bootstrap`, `dev`, `prod`, `test-fixtures`).
- **IaC Security (`checkov`):** 0 failed checks trên toàn bộ thư mục `terraform/`.
- **GitHub Actions CI/CD:** Đều đạt trạng thái **PASSED (Green)** trên `main`.
