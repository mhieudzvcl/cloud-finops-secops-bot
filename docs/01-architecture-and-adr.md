# 01 — Kiến trúc Event-Driven, Safety Guardrails & Architecture Decision Records (ADR)

Tài liệu này mô tả kiến trúc thực tế đã được triển khai trong repository `cloud-finops-secops-bot`, bao gồm cơ chế phát hiện 2 luồng song song, 4 lớp bảo vệ sản xuất (Safety Guardrails), thiết kế bảng DynamoDB Single-Table và các quyết định kiến trúc (**ADR-001 -> ADR-007**).

---

## 1. Thiết kế Hai Chế độ Hoạt động (Dual-Mode Detection)

Hệ thống CloudShield kết hợp giữa kiểm toán định kỳ và phản ứng sự cố bảo mật theo thời gian thực:

1. **Scheduled FinOps & Compliance Audit (Batch Mode — `src/handlers/daily_scanner.py`):**
   * **EventBridge Scheduler** (`terraform/modules/triggers/main.tf`) chạy hàng ngày lúc `08:00 GMT+7` (`cron(0 1 * * ? *)`).
   * Lambda `cloudshield-daily-scanner-<env>` (chạy dưới IAM Role chỉ đọc) quét toàn bộ 10 rules (5 FinOps + 5 SecOps) trên danh sách `TARGET_REGIONS` (chạy các global rule S3/IAM đúng 1 lần), ghi từng finding + tổng hợp `RUN#<YYYY-MM-DD>` vào DynamoDB, xuất báo cáo JSON & CSV mã hóa `AES256` lên S3, đẩy Custom Metrics lên CloudWatch EMF và gửi **Daily Executive Digest** (Telegram HTML / Slack Block Kit / SNS).
2. **Real-Time Security Guardrail (Event-Driven Mode — `src/handlers/realtime_guard.py` -> `src/handlers/remediator.py`):**
   * **AWS CloudTrail** (Multi-Region Management Trail, log file validation) ghi nhận mọi lời gọi API quản trị.
   * **EventBridge Rule** bắt tức thì 5 sự kiện rủi ro cao:
     * `AuthorizeSecurityGroupIngress` (`SEC-001`)
     * `PutBucketPublicAccessBlock` / `DeleteBucketPublicAccessBlock` (`SEC-002`)
     * `DeleteBucketEncryption` (`SEC-003`)
     * `CreateAccessKey` (`SEC-004`)
   * Đẩy sự kiện qua **Amazon SQS** (có **Dead-Letter Queue** với `maxReceiveCount = 3`) -> kích hoạt `cloudshield-realtime-guard-<env>` với cơ chế **SQS Partial Batch Failure** (`ReportBatchItemFailures`).
   * Với các rule thuộc `REMEDIATION_ALLOWLIST`, scanner gọi tách biệt sang Lambda `cloudshield-remediator-<env>` để khắc phục trong **< 15 giây** và bắn cảnh báo đỏ kèm `actor_arn` người thực hiện.

---

## 2. Cơ chế An toàn cho Auto-Remediation (4-Layer Safety Guardrails)

Hệ thống áp dụng 4 lớp bảo vệ độc lập tại `src/rules/base.py`, `src/handlers/remediator.py` và `terraform/modules/lambda/main.tf`:

1. **Tách biệt IAM Role (Principle of Least Privilege):**
   * `cloudshield-scanner-role-<env>`: **Chỉ có quyền Read-Only** (`ec2:Describe*`, `s3:Get*`/`List*`, `iam:List*`, `logs:Describe*`, `rds:Describe*`) + quyền ghi audit DynamoDB/S3 và `lambda:InvokeFunction` sang remediator. Không thể sửa hay xóa bất kỳ tài nguyên workload nào.
   * `cloudshield-remediator-role-<env>`: Chỉ được cấp đúng các action khắc phục (`ec2:RevokeSecurityGroupIngress`, `ec2:CreateSnapshot`, `ec2:DeleteVolume`, `ec2:ReleaseAddress`, `s3:PutBucketPublicAccessBlock`, `s3:PutEncryptionConfiguration`, `logs:PutRetentionPolicy`) kèm **IAM Condition** `StringNotEquals: aws:ResourceTag/finops:protected = true`.
2. **Global Dry-Run Toggle (An toàn mặc định & không thể hạ cấp):**
   * Biến môi trường `DRY_RUN=true` mặc định bật ở `dev`. Trong `src/handlers/remediator.py`, payload sự kiện chỉ có thể làm chế độ nghiêm ngặt hơn (`effective_dry_run = config.dry_run or bool(event.get("dry_run", False))`), không bao giờ vượt qua được khóa `DRY_RUN=true` toàn cục.
3. **Tag-Based Exemption & Prod Protection:**
   * Tài nguyên gắn `finops:ignore=true`, `finops:protected=true`, hoặc `secops:approved-exception=<ticket-id>` được đánh dấu `EXEMPTED` và không bị chỉnh sửa.
   * Riêng `FIN-005` tự động miễn trừ Log Group có tag `env=prod` / `environment=prod`; `FIN-001` luôn tạo safety snapshot trước và chỉ xóa EBS khi có tag `auto-clean=true`; `SEC-001` chỉ thu hồi đúng CIDR `0.0.0.0/0` / `::/0` mà giữ nguyên các CIDR nội bộ trên cùng rule.
4. **Audit Trail & TTL (DynamoDB Single-Table):**
   * Mọi finding, kết quả remediation (`DETECTED`, `REMEDIATED`, `DRY_RUN`, `EXEMPTED`, `SKIPPED`, `FAILED`) và tổng hợp lần chạy hằng ngày đều được lưu kèm `actor_arn` và tự động dọn dẹp sau 90 ngày bằng DynamoDB TTL.

---

## 3. Thiết kế Schema DynamoDB (Single-Table Design — `src/common/storage.py`)

| Attribute | Kiểu | Mô tả & Ví dụ thực tế |
| :--- | :--- | :--- |
| `pk` (Partition Key) | String | `RULE#SEC-001` (finding/remediation) hoặc `RUN#2026-12-27` (daily summary) |
| `sk` (Sort Key) | String | `RES#sg-0a1b2c3d#2026-12-27T08:00:05Z` hoặc `SUMMARY#2026-12-27T08:00:10Z` |
| `rule_id` | String | `FIN-001` .. `SEC-005` |
| `resource_id` | String | ID tài nguyên (`sg-0a1b2c3d`, `vol-098765`, `my-bucket`, `alice:mfa`) |
| `region` | String | `ap-southeast-1` hoặc `global` |
| `category` | String | `FINOPS` hoặc `SECOPS` |
| `severity` | String | `CRITICAL` / `HIGH` / `MEDIUM` / `LOW` |
| `estimated_monthly_savings_usd` | Number (`Decimal`) | `12.80` |
| `status` | String | `DETECTED` / `REMEDIATED` / `DRY_RUN` / `EXEMPTED` / `SKIPPED` / `FAILED` |
| `action_taken` | String | VD: `revoke_security_group_ingress:sg-0a1b2c3d` |
| `actor_arn` | String | ARN người gọi API từ CloudTrail `userIdentity` |
| `ttl` | Number | Unix epoch sau 90 ngày (`now + AUDIT_TTL_DAYS * 86400`) |

---

## 4. Architecture Decision Records (ADR)

### ADR-001: Chọn Serverless (Lambda + EventBridge + SQS) thay vì Container chạy 24/7
* **Quyết định:** AWS Lambda (Python 3.12) + EventBridge Scheduler/Rules + SQS/DLQ.
* **Lý do:** Workload chạy đột biến (1 batch/ngày + sự kiện real-time rải rác) nên pay-per-use đưa chi phí về **\$0.00/tháng** trong AWS Free Tier, không tốn chi phí quản trị OS/node.

### ADR-002: Đặt Amazon SQS + Dead-Letter Queue (DLQ) giữa EventBridge và Lambda
* **Quyết định:** SQS main queue (`visibility_timeout = 180s`, `maxReceiveCount = 3`) + SQS DLQ (retention 14 ngày) + `ReportBatchItemFailures` + CloudWatch Alarm khi DLQ > 0.
* **Lý do:** Đảm bảo **At-least-once delivery**, cô lập message lỗi trong batch mà không làm hỏng các sự kiện hợp lệ khác, hỗ trợ SQS DLQ Redrive sau khi vá lỗi.

### ADR-003: Dùng `moto` để Mock AWS Services trong Unit Tests
* **Quyết định:** Dùng `pytest` + `moto[ec2,s3,iam,logs,rds,dynamodb,ssm,sns,sqs,awslambda]` trong `tests/` với ngưỡng coverage gate `--cov-fail-under=85` (thực tế đạt **93.82%**).
* **Lý do:** Kiểm thử nhanh, miễn phí 100%, không cần AWS credentials thật khi chạy PR checks.

### ADR-004: Lưu ChatOps Secrets trong AWS SSM Parameter Store (`SecureString`)
* **Quyết định:** Đọc token Telegram/Slack qua `SSMParameterCache` (`src/common/config.py`) lúc cold-start thay vì biến môi trường Lambda plaintext.
* **Lý do:** Tránh lộ secret trong Terraform state và `GetFunctionConfiguration`, hỗ trợ xoay vòng token không cần redeploy.

### ADR-005: Tách biệt IaC của hệ thống chính và `test-fixtures/`
* **Quyết định:** Đặt 3 tài nguyên test cố tình vi phạm vào `test-fixtures/` với state độc lập, tách khỏi `terraform/` để Checkov kiểm soát nghiêm ngặt hạ tầng production.

### ADR-006: Sử dụng AWS Lambda ARM64 (Graviton2) & Cross-Platform Wheel Packaging
* **Quyết định:** Cấu hình `architectures = ["arm64"]` cho cả 3 Lambda và bổ sung `--platform manylinux2014_aarch64 --python-version 3.12` trong `scripts/build_lambda.py`.
* **Lý do:** Graviton2 rẻ hơn ~20% và hiệu năng tốt hơn x86_64; build cross-platform cho phép đóng gói artifact chuẩn Linux ARM64 trực tiếp từ Windows/macOS hoặc GitHub Actions.

### ADR-007: Dùng GitHub Actions OIDC & S3 Native State Locking trong `terraform/bootstrap/`
* **Quyết định:** Loại bỏ hoàn toàn static AWS Access Key trong CI/CD bằng `aws_iam_openid_connect_provider` + 2 role tách biệt `dev`/`prod` có điều kiện `sub` khớp `repo:mhieudzvcl/cloud-finops-secops-bot:*` và phạm vi S3 giới hạn theo prefix `cloudshield-*`, kết hợp AWS Budgets \$1/\$5.
