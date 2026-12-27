# 01 — Kiến trúc Event-Driven, Safety Guardrails & Architecture Decision Records (ADR)

---

## 1. Thiết kế Hai Chế độ Hoạt động (Dual-Mode Detection)

Một hệ thống Cloud Security & FinOps chuyên nghiệp không chỉ chạy cron định kỳ (vì chờ tới sáng hôm sau mới phát hiện cổng SSH bị mở ra internet thì đã bị hack mất rồi!). Do đó, CloudShield hoạt động theo **2 luồng song song**:

1. **Scheduled FinOps & Compliance Audit (Batch Mode):**
   * **EventBridge Scheduler** kích hoạt hàng ngày lúc `08:00 (GMT+7)`.
   * Lambda Scanner quét qua toàn bộ các vùng cấu hình (multi-region support, mặc định `ap-southeast-1`) cho cả 10 rules, tổng hợp tổng số tiền lãng phí ước tính (`USD/tháng`), lưu bản snapshot JSON vào S3 và gửi **Daily Executive Digest** về Slack/Telegram.
2. **Real-Time Security Guardrail (Event-Driven Mode):**
   * **AWS CloudTrail** ghi nhận mọi lời gọi API quản trị.
   * **EventBridge Rule** bắt tức thì các sự kiện nguy hiểm:
     * `AuthorizeSecurityGroupIngress` (ai đó mở rule Inbound cho Security Group)
     * `PutBucketPublicAccessBlock` / `DeleteBucketPublicAccessBlock` (ai đó mở public S3)
     * `CreateAccessKey` (tạo khóa IAM mới)
   * Đẩy sự kiện qua **Amazon SQS** (có **Dead-Letter Queue**) -> kích hoạt Lambda xử lý trong vòng **< 10 giây**.

---

## 2. Cơ chế An toàn cho Auto-Remediation (Safety Guardrails)

Trong thực tế doanh nghiệp, điều đáng sợ nhất của một con bot tự sửa hạ tầng là **sửa nhầm làm sập Production**. Bạn PHẢI thiết kế 4 lớp bảo vệ sau (đây là thứ khiến interviewer gật gù công nhận tư duy Production của bạn):

1. **Tách biệt IAM Role (Principle of Least Privilege):**
   * `lambda-scanner-role`: **Chỉ có quyền Read-Only** (`ec2:Describe*`, `s3:Get*`, `iam:List*`, `logs:Describe*`). Không bao giờ có quyền xóa hay sửa bất cứ tài nguyên nào!
   * `lambda-remediator-role`: Chỉ được cấp **đúng 4 hành động cụ thể** (`ec2:RevokeSecurityGroupIngress`, `s3:PutBucketPublicAccessBlock`, `s3:PutBucketEncryption`, `logs:PutRetentionPolicy`), và có **Condition** cấm đụng vào các tài nguyên có tag `finops:protected = true`.
2. **Global Dry-Run Toggle:**
   * Biến môi trường `DRY_RUN=true` (mặc định bật ở `dev` và khi mới triển khai). Khi bật, bot chỉ ghi nhận *"Would revoke port 22 on sg-xxx"* vào DynamoDB và gửi thông báo mà **không thực thi thay đổi**.
3. **Tag-Based Exemption (Cơ chế ngoại lệ):**
   * Bất kỳ tài nguyên nào gắn tag `finops:ignore = true` hoặc `secops:approved-exception = <ticket-id>` sẽ được bỏ qua tự động Remediation (nhưng vẫn được ghi log audit để kiểm toán định kỳ).
4. **Idempotency & Audit Trail (DynamoDB):**
   * Mọi phát hiện (Finding) và hành động khắc phục đều ghi vào bảng DynamoDB với khóa `PK = FINDING#<rule_id>#<resource_id>`, `SK = <timestamp>`, kèm `actor` (ai gây ra sự kiện từ CloudTrail `userIdentity`), trạng thái `DETECTED / REMEDIATED / EXEMPTED / FAILED`, và TTL 90 ngày tự dọn dẹp dữ liệu cũ.

---

## 3. Thiết kế Schema DynamoDB (Single-Table Design)

| Attribute | Kiểu | Mô tả & Ví dụ |
| :--- | :--- | :--- |
| `pk` (Partition Key) | String | `RULE#SEC-001` hoặc `RUN#2026-12-27` |
| `sk` (Sort Key) | String | `RES#sg-0a1b2c3d#2026-12-27T08:00:05Z` |
| `resource_id` | String | ID tài nguyên (`sg-0a1b2c3d`, `vol-098765`, `my-bucket`) |
| `region` | String | `ap-southeast-1` |
| `category` | String | `FINOPS` hoặc `SECOPS` |
| `severity` | String | `CRITICAL` / `HIGH` / `MEDIUM` / `LOW` |
| `estimated_monthly_savings_usd` | Number | `12.80` (dành cho FinOps rules) |
| `status` | String | `DETECTED` / `REMEDIATED` / `DRY_RUN` / `EXEMPTED` |
| `actor_arn` | String | ARN người gây ra cấu hình sai (nếu bắt từ CloudTrail) |
| `ttl` | Number | Unix epoch sau 90 ngày (DynamoDB tự xóa miễn phí) |

---

## 4. Architecture Decision Records (ADR)

### ADR-001: Chọn Serverless (Lambda + EventBridge + SQS) thay vì Container chạy 24/7 (ECS/EKS)
* **Bối cảnh:** Workload chạy theo kiểu đột biến (1 lần quét/ngày tốn ~5 giây, cộng thêm vài sự kiện real-time rải rác).
* **Quyết định:** Dùng AWS Lambda (Python 3.12) + EventBridge + SQS.
* **Lý do:** Mô hình tính tiền pay-per-use giúp chi phí về **\$0/tháng**, không cần quản lý OS/patching/node scaling, tự động mở rộng khi có hàng trăm sự kiện CloudTrail nổ ra cùng lúc.

### ADR-002: Đặt Amazon SQS + Dead-Letter Queue (DLQ) giữa EventBridge và Lambda
* **Bối cảnh:** EventBridge có thể gọi trực tiếp Lambda, nhưng nếu AWS API bị rate-limit (`ThrottlingException`) hoặc Slack Webhook lỗi tạm thời, sự kiện bảo mật quan trọng có thể bị mất.
* **Quyết định:** Chèn SQS làm bộ đệm (buffer) với `maxReceiveCount = 3` và chuyển message thất bại sang DLQ kèm CloudWatch Alarm.
* **Lý do:** Đảm bảo tính bền bỉ (**At-least-once delivery**), kiểm soát concurrency và dễ dàng replay sự kiện bị lỗi sau khi fix bug.

### ADR-003: Dùng `moto` để Mock AWS Services trong Unit Tests
* **Bối cảnh:** Kiểm thử code `boto3` trực tiếp trên tài khoản AWS thật vừa tốn tiền, vừa chậm, vừa nguy hiểm (rủi ro xóa nhầm tài nguyên).
* **Quyết định:** Sử dụng thư viện **`moto`** trong `pytest` để giả lập hoàn chỉnh EC2, S3, IAM, DynamoDB, CloudWatch Logs ngay trong bộ nhớ RAM khi chạy GitHub Actions.
* **Lý do:** Bộ test chạy xong trong < 5 giây, miễn phí 100%, không cần AWS credentials khi chạy PR checks.

### ADR-004: Dùng AWS SSM Parameter Store / Secrets Manager cho Webhook URL thay vì truyền Plaintext trong Terraform Env
* **Bối cảnh:** Slack/Telegram Bot Token là thông tin nhạy cảm; nếu đặt trực tiếp vào `environment` của Lambda sẽ lộ trong Terraform State và AWS Console.
* **Quyết định:** Lưu token vào SSM Parameter Store (`SecureString` mã hóa KMS), Lambda đọc lúc cold-start và cache trong bộ nhớ.

### ADR-005: Tách biệt IaC của hệ thống chính và IaC của `test-fixtures/`
* **Bối cảnh:** Cần demo thực tế bot phát hiện lỗ hổng (như mở port 22, tạo EBS thừa) nhưng không được để các tài nguyên kém bảo mật này lẫn vào code hạ tầng Production.
* **Quyết định:** Tạo thư mục độc lập `test-fixtures/` có state riêng, chỉ `apply` trong 5 phút để demo/quay video rồi `destroy` ngay lập tức.
