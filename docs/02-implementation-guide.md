# 02 — Lộ trình Triển khai & Kiểm chứng Từng Phase (Implementation Guide)

Tài liệu này ghi nhận chi tiết quá trình triển khai từ **Phase 0 đến Phase 7** kèm file thực tế trong repo và lệnh nghiệm thu cho từng giai đoạn. Xem thêm quy trình triển khai thực tế lên AWS & xử lý sự cố tại [`DEPLOYMENT.md`](../DEPLOYMENT.md).

---

## Phase 0: Bootstrap AWS, An toàn Chi phí & ChatOps

* **Đã triển khai:**
  * [`terraform/bootstrap/`](../terraform/bootstrap/main.tf): Tạo S3 Remote State bucket (versioning, `AES256`, public access block, TLS-only), GitHub Actions OIDC Provider + 2 deploy role tách biệt `dev`/`prod` (phạm vi S3 khóa theo prefix `cloudshield-*`), và AWS Budgets cảnh báo tại **\$1** và **\$5**.
  * [`scripts/test_chatops.py`](../scripts/test_chatops.py): Script kiểm tra kết nối Telegram/Slack từ biến môi trường hoặc AWS SSM Parameter Store (`--from-ssm`).
* **Nghiệm thu:**
  ```powershell
  .\scripts\deploy.ps1 -Target bootstrap -Action apply
  python scripts/test_chatops.py --env dev --region ap-southeast-1 --from-ssm
  ```

---

## Phase 1: Rule Engine Plugin & 10 Rules (`src/`)

* **Đã triển khai:**
  * Core framework: [`src/common/models.py`](../src/common/models.py), [`src/common/config.py`](../src/common/config.py), [`src/common/storage.py`](../src/common/storage.py), [`src/common/notifier.py`](../src/common/notifier.py), [`src/common/observability.py`](../src/common/observability.py).
  * Plugin contract & registry: [`src/rules/base.py`](../src/rules/base.py), [`src/rules/registry.py`](../src/rules/registry.py).
  * **5 FinOps Rules (`src/rules/finops/`):** `ebs_unattached.py` (`FIN-001`), `eip_unused.py` (`FIN-002`), `old_snapshots.py` (`FIN-003`), `stopped_ec2.py` (`FIN-004`), `log_group_retention.py` (`FIN-005`).
  * **5 SecOps Rules (`src/rules/secops/`):** `sg_open_admin_ports.py` (`SEC-001`), `s3_public_access.py` (`SEC-002`), `s3_encryption.py` (`SEC-003`), `iam_hygiene.py` (`SEC-004`), `rds_public.py` (`SEC-005`).
  * **Handlers & Local CLI:** [`src/handlers/daily_scanner.py`](../src/handlers/daily_scanner.py), [`src/handlers/realtime_guard.py`](../src/handlers/realtime_guard.py), [`src/handlers/remediator.py`](../src/handlers/remediator.py), [`src/cli.py`](../src/cli.py).
* **Nghiệm thu:**
  ```powershell
  python -m src.cli --dry-run --regions ap-southeast-1 --format table
  ```

---

## Phase 2: Unit Test Toàn diện với `pytest` + `moto` (`tests/`)

* **Đã triển khai:** 5 file test phủ toàn bộ 10 rules, 4 lớp guardrails, handlers, DynamoDB/S3 storage, ChatOps notifier, SSM cache, CLI và operational scripts:
  * [`tests/conftest.py`](../tests/conftest.py)
  * [`tests/test_finops_rules.py`](../tests/test_finops_rules.py)
  * [`tests/test_secops_rules.py`](../tests/test_secops_rules.py)
  * [`tests/test_sg_open_admin_ports.py`](../tests/test_sg_open_admin_ports.py)
  * [`tests/test_handlers_and_cli.py`](../tests/test_handlers_and_cli.py)
  * [`tests/test_guardrails_and_scripts.py`](../tests/test_guardrails_and_scripts.py)
* **Kết quả nghiệm thu thực tế:**
  ```powershell
  pytest --cov=src --cov-report=term-missing --cov-fail-under=85
  # Kết quả: 23 passed | Total coverage: 93.82%
  ```

---

## Phase 3: Hạ tầng Serverless bằng Modular Terraform (`terraform/`)

* **Đã triển khai 5 modules độc lập:**
  * [`terraform/modules/storage/`](../terraform/modules/storage/main.tf): DynamoDB Single-Table (`PAY_PER_REQUEST`, PITR, SSE, TTL) + S3 Reports Bucket (versioning, `AES256`, lifecycle 90d + multipart abort, TLS-only).
  * [`terraform/modules/messaging/`](../terraform/modules/messaging/main.tf): SQS Main Queue + DLQ (`maxReceiveCount = 3`, SSE) + SNS Topic mã hóa KMS.
  * [`terraform/modules/lambda/`](../terraform/modules/lambda/main.tf): 3 Lambda ARM64 Python 3.12 (`daily_scanner`, `realtime_guard`, `remediator`) + X-Ray Active + tách 2 IAM Role ReadOnly / Scoped Write.
  * [`terraform/modules/triggers/`](../terraform/modules/triggers/main.tf): Free-tier CloudTrail + EventBridge Scheduler (`08:00 GMT+7`) + Real-Time EventBridge Rule -> SQS.
  * [`terraform/modules/observability/`](../terraform/modules/observability/main.tf): CloudWatch Dashboard + Alarms cho DLQ và Lambda Errors.
* **2 môi trường tách biệt & công cụ đóng gói:** [`terraform/environments/dev/`](../terraform/environments/dev/main.tf), [`terraform/environments/prod/`](../terraform/environments/prod/main.tf), [`scripts/build_lambda.py`](../scripts/build_lambda.py), [`scripts/deploy.ps1`](../scripts/deploy.ps1), [`scripts/deploy.sh`](../scripts/deploy.sh).
* **Kết quả nghiệm thu thực tế:** `terraform fmt -check`, `terraform validate` xanh trên cả 4 stack (`bootstrap`, `dev`, `prod`, `test-fixtures`); Checkov đạt **0 failed checks**.

---

## Phase 4: DevSecOps CI/CD Pipeline (`.github/workflows/`)

* [`pr-checks.yml`](../.github/workflows/pr-checks.yml): Tự động chạy `ruff check/format`, `bandit -r src/`, `pytest --cov=src --cov-fail-under=85`, `gitleaks`, `terraform fmt/validate`, `checkov` và `infracost` (khi có `INFRACOST_API_KEY`).
* [`deploy.yml`](../.github/workflows/deploy.yml): Build artifact Lambda ARM64 zip -> AWS OIDC deploy `dev` tự động -> chờ Manual Approval tại GitHub Environment `production` trước khi deploy `prod`.
* **Kết quả nghiệm thu:** Cả 2 workflow đã chạy và **PASSED (Green)** trên `main`.

---

## Phase 5: Báo cáo ChatOps & Lưu trữ Audit

* Định dạng thông báo Telegram HTML và Slack Block Kit tại [`src/common/notifier.py`](../src/common/notifier.py) gồm:
  * **Daily Digest:** Tổng số Critical SecOps, số tài nguyên đã Auto-remediated, tổng tiền tiết kiệm FinOps (`USD/tháng` và `USD/năm`), chi tiết từng tài nguyên kèm trạng thái.
  * **Real-Time Alert:** Cảnh báo đỏ kèm `Rule ID`, `Resource ID`, `Region`, `Status`, `Actor ARN` và hành động đã thực thi.

---

## Phase 6 & 7: Kiểm thử Live với `test-fixtures/` & Nghiệm thu Billing

1. Dựng 3 tài nguyên lỗi mẫu trong 5 phút bằng `.\scripts\deploy.ps1 -Target fixtures -Action apply -AutoApprove`.
2. Đối soát tự động bằng [`scripts/verify_live_demo.py`](../scripts/verify_live_demo.py) để xác nhận Security Group đã đóng port 22, DynamoDB có bản ghi `RULE#SEC-001` và S3 có báo cáo ngày.
3. Hủy ngay bằng `.\scripts\deploy.ps1 -Target fixtures -Action destroy -AutoApprove` và kiểm tra AWS Cost Explorer xác nhận chi phí **\$0.00/tháng**.
