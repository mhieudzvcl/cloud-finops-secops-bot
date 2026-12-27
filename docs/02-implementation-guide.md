# 02 — Hướng dẫn Triển khai Chi tiết Từng Bước (Step-by-Step Implementation Guide)

Lộ trình gồm **7 Phase**, dự kiến hoàn thành trong **1–2 tuần** (mỗi ngày 2 giờ).

---

## Phase 0: Chuẩn bị Môi trường & An toàn Tài khoản AWS (Ngày 1)

1. **Cài đặt công cụ local:**
   * Python 3.12+, `uv` hoặc `poetry`/`pip`, `pytest`, `ruff`, `bandit`
   * `terraform` (>= 1.9), `checkov`, `infracost`, `gitleaks`
   * `aws` CLI v2
2. **Thiết lập AWS an toàn:**
   * Tạo **AWS Budget Alert** ở mức \$1 và \$5.
   * Tạo 1 Telegram Bot (qua `@BotFather`, miễn phí 100%, dễ làm hơn Slack) hoặc Slack Incoming Webhook.
   * Lưu Bot Token + Chat ID vào **AWS SSM Parameter Store** dạng `SecureString`:
     * `/cloudshield/dev/telegram_bot_token`
     * `/cloudshield/dev/telegram_chat_id`
   * Tạo S3 bucket cho Terraform Remote State và **AWS OIDC Role** cho GitHub Actions.

**Nghiệm thu Phase 0:**
- Có thể gửi 1 tin nhắn test tới Telegram/Slack bằng PowerShell/curl thành công.

---

## Phase 1: Thiết kế & Lập trình Rule Engine bằng Python (`boto3`) (Ngày 2–4)

### 1.1. Áp dụng kiến trúc Plugin sạch (dễ mở rộng thêm rule mới trong 5 phút)
* Tạo abstract base class `BaseRule` với 3 phương thức:
  * `scan(session, region) -> list[Finding]`
  * `can_remediate(finding) -> bool` (kiểm tra tag `finops:ignore=true` và `DRY_RUN`)
  * `remediate(session, finding) -> RemediationResult`
* Tạo Data Class chuẩn cho `Finding` (gồm `rule_id`, `category`, `severity`, `resource_id`, `region`, `description`, `estimated_monthly_savings_usd`, `tags`, `actor_arn`).

### 1.2. Hiện thực 10 Rule cốt lõi
* **Nhóm FinOps (`src/rules/finops/`):**
  1. `ebs_unattached.py`: Tìm EBS `status == 'available'`, tính tiền lãng phí theo loại ổ (`gp3`: \$0.08/GB, `gp2`: \$0.10/GB, `io1`: \$0.125/GB).
  2. `eip_unused.py`: Tìm Elastic IP không có `AssociationId` (\$3.60/tháng mỗi IP).
  3. `old_snapshots.py`: Tìm EBS Snapshot thuộc `OwnerIds=['self']` cũ hơn `MAX_SNAPSHOT_AGE_DAYS` (mặc định 90 ngày).
  4. `stopped_ec2.py`: Tìm EC2 ở trạng thái `stopped` lâu ngày kèm tổng dung lượng EBS đang gắn.
  5. `log_group_retention.py`: Tìm CloudWatch Log Group có `retentionInDays` là `None` -> remediation: gọi `put_retention_policy(retentionInDays=30)`.
* **Nhóm SecOps (`src/rules/secops/`):**
  6. `sg_open_admin_ports.py`: Tìm Inbound Rule có `0.0.0.0/0` hoặc `::/0` mở port `22`, `3389`, `3306`, `5432` -> remediation: `revoke_security_group_ingress`.
  7. `s3_public_access.py`: Kiểm tra `get_public_access_block` -> nếu tắt bất kỳ cờ nào trong 4 cờ, bật lại cả 4 cờ.
  8. `s3_encryption.py`: Kiểm tra `get_bucket_encryption` -> nếu chưa bật, cấu hình `AES256`.
  9. `iam_hygiene.py`: Tìm IAM User không có MFA (`list_mfa_devices` rỗng) hoặc Access Key `Active` cũ hơn 90 ngày.
  10. `rds_public.py`: Tìm DB Instance có `PubliclyAccessible == True`.

### 1.3. Structured Logging & X-Ray Tracing
* Dùng **AWS Lambda Powertools for Python** (`aws-lambda-powertools`):
  * Tự động ghi JSON logs có `correlation_id`, `function_name`, `cold_start`.
  * Tự động gắn **AWS X-Ray Tracer** (`@tracer.capture_lambda_handler`) và **Custom CloudWatch Metrics** (`FindingsDetected`, `RemediationsSucceeded`, `EstimatedMonthlySavingsUSD`).

**Nghiệm thu Phase 1:**
- Chạy local CLI mode (`python -m src.cli --dry-run`) quét thử tài khoản AWS thật ở chế độ chỉ đọc và in ra bảng báo cáo JSON đẹp mắt.

---

## Phase 2: Viết Unit Test toàn diện với `pytest` + `moto` (Ngày 5–6)

Đây là điểm phân biệt lập trình viên DevOps chuyên nghiệp với người chỉ viết script chạy tạm:
1. Viết test cho **từng rule một** bằng `@mock_aws` của `moto`:
   * Case 1: Có tài nguyên vi phạm -> bot phát hiện đúng `Finding` và tính đúng `estimated_monthly_savings_usd`.
   * Case 2: Tài nguyên vi phạm nhưng có tag `finops:ignore=true` -> bot gắn trạng thái `EXEMPTED`, **không remediate**.
   * Case 3: Bật `DRY_RUN=true` -> bot trả về `DRY_RUN`, tài nguyên trên mock AWS vẫn giữ nguyên.
   * Case 4: Tắt `DRY_RUN=false` -> bot gọi API khắc phục (VD: đóng port 22 thành công, xác nhận lại bằng `describe_security_groups` không còn rule `0.0.0.0/0:22`).
2. Cài `pytest-cov` và yêu cầu coverage tối thiểu **85%**.

```powershell
pytest --cov=src --cov-report=term-missing --cov-fail-under=85
```

**Nghiệm thu Phase 2:**
- Toàn bộ unit tests xanh (Passed), coverage >= 85%, chạy trong vài giây không cần kết nối AWS thật.

---

## Phase 3: Hạ tầng Serverless bằng Terraform (Ngày 7–9)

### 3.1. Các Module Terraform cần xây dựng
* `modules/storage`:
  * DynamoDB Table `cloudshield-findings-<env>` (Billing Mode: `PAY_PER_REQUEST`, bật PITR cho `prod`, bật `ttl`, Server-Side Encryption).
  * S3 Bucket `cloudshield-reports-<env>-<id>` (Block Public Access, Encryption KMS/AES256, Lifecycle rule tự xóa báo cáo cũ sau 90 ngày).
* `modules/messaging`:
  * SQS Main Queue + SQS Dead-Letter Queue (`maxReceiveCount = 3`).
  * SNS Topic để đẩy thông báo.
* `modules/lambda`:
  * Đóng gói code + dependencies (dùng Lambda Layer hoặc `archive_file` / Docker Lambda).
  * Tạo **2 Lambda tách biệt**: `scanner` (ReadOnly IAM Role) và `remediator` (Scoped Write IAM Role).
  * Cấu hình `tracing_config { mode = "Active" }` (AWS X-Ray) và `log_group` retention 14 ngày.
* `modules/triggers`:
  * **CloudTrail** (1 trail quản lý miễn phí, nếu tài khoản chưa có).
  * **EventBridge Scheduler** chạy `cron(0 1 * * ? *)` (tức 08:00 sáng giờ Việt Nam).
  * **EventBridge Rule** bắt sự kiện real-time từ CloudTrail (`AuthorizeSecurityGroupIngress`, `PutBucketPublicAccessBlock`, `DeleteBucketPublicAccessBlock`) đẩy vào SQS.
* `modules/observability`:
  * **CloudWatch Dashboard** (dựng bằng Terraform JSON!) hiển thị: Số lượng lỗ hổng phát hiện theo ngày, Tổng `$` tiết kiệm ước tính, Lambda Errors, Duration P95, số message trong DLQ.
  * **CloudWatch Alarms**: Báo động nếu `DLQ ApproximateNumberOfMessagesVisible > 0` hoặc `Lambda Errors > 0`.

**Nghiệm thu Phase 3:**
- `checkov -d terraform/` đạt 0 lỗi Critical/High.
- `terraform apply` thành công trên môi trường `dev`.

---

## Phase 4: DevSecOps CI/CD Pipeline với GitHub Actions (Ngày 10–11)

Xây dựng 2 workflow trong `.github/workflows/`:
1. **`pr-checks.yml` (Chạy trên mọi Pull Request):**
   * `ruff check` & `ruff format --check` (lint Python)
   * `bandit -r src/` (SAST quét lỗ hổng bảo mật trong code Python)
   * `gitleaks` (chống lộ secret)
   * `pytest --cov=src --cov-fail-under=85`
   * `terraform fmt -check`, `terraform validate`, `checkov -d terraform/`
   * `infracost` comment ước tính chi phí ngay lên PR (thấy rõ **\$0.00/month**!)
2. **`deploy.yml` (Chạy khi merge vào `main`):**
   * Dùng **AWS OIDC** xác thực.
   * Build gói Lambda zip (hoặc Docker image push ECR).
   * Tự động deploy môi trường `dev`.
   * Chờ **Manual Approval** (GitHub Environment Protection Rule) trước khi deploy lên `prod`.

---

## Phase 5: Báo cáo ChatOps đẹp mắt & Trực quan hóa (Ngày 12)

Đừng gửi tin nhắn text khô khan! Hãy định dạng báo cáo Telegram (HTML) hoặc Slack (Block Kit) thật sắc nét:
* Tiêu đề: `🛡️ CloudShield Daily Report (2026-12-27 | ap-southeast-1)`
* Tóm tắt nhanh:
  * 🔴 **Critical SecOps:** 1 (Auto-remediated: 1)
  * 🟡 **FinOps Waste Found:** 3 tài nguyên — **Tiết kiệm ước tính: \$24.60 / tháng (\$295.20 / năm)**
* Chi tiết từng tài nguyên kèm: `Rule ID`, `Resource ID`, `Trạng thái (REMEDIATED / DRY_RUN)`, và `Người tạo (Actor ARN)` nếu bắt qua CloudTrail.

---

## Phase 6: Kiểm thử Live an toàn với `test-fixtures/` (Ngày 13)

Để chứng minh dự án **hoạt động thật trên AWS** (không chỉ là lý thuyết):
1. Tạo thư mục riêng `test-fixtures/` với Terraform tạo ra **3 tài nguyên vi phạm có chủ đích** (gắn tag `Purpose = cloudshield-demo`, chi phí < \$0.01 vì chỉ tồn tại 5 phút):
   * 1 Security Group mới mở `0.0.0.0/0` cổng `22` (SSH).
   * 1 EBS Volume `gp3` 10GB không gắn vào EC2 nào.
   * 1 CloudWatch Log Group không đặt retention.
2. Chạy `terraform apply` trong `test-fixtures/`.
3. **Quan sát phép màu (quay màn hình lại ngay bước này!):**
   * Trong vòng **5–15 giây**, CloudTrail -> EventBridge -> SQS -> Lambda phát hiện Security Group mở port 22, **tự động thu hồi rule SSH** và bắn cảnh báo đỏ về Telegram/Slack ghi rõ tên user đã mở port!
   * Kích hoạt thủ công Lambda Daily Scanner (hoặc chờ cron) -> nhận báo cáo FinOps chỉ ra ổ EBS 10GB lãng phí \$0.80/tháng và tự set retention 30 ngày cho Log Group.
   * Mở **DynamoDB** xem bản ghi Audit Trail, mở **AWS X-Ray** xem Service Map, mở **CloudWatch Dashboard** chụp ảnh.
4. Chạy ngay `terraform destroy` trong `test-fixtures/` để dọn sạch 3 tài nguyên test.

---

## Phase 7: Đóng gói & Kiểm tra Billing (Ngày 14)

* Kiểm tra lại **AWS Cost Explorer** sau 48 giờ để xác nhận chi phí thực tế là **\$0.00**.
* Chụp ảnh màn hình:
  1. Tin nhắn cảnh báo Real-time & Daily Report trên Telegram/Slack.
  2. AWS X-Ray Service Map & CloudWatch Dashboard.
  3. PR GitHub Actions với pytest coverage + Bandit + Checkov + Infracost (\$0/month).
* Đưa tất cả vào `README.md` kèm video demo 2 phút.
