# 04 — Hướng dẫn Đưa vào CV, Kịch bản Demo & Bộ Câu hỏi Phỏng vấn

---

## 1. Cách viết vào CV (Cập nhật theo số liệu kiểm chứng thực tế)

### Phiên bản Tiếng Anh (Khuyên dùng)
> **CloudShield FinOps — Serverless AWS Cost Optimization & Security Compliance Engine (AWS, Terraform, Python)** | [GitHub](https://github.com/mhieudzvcl/cloud-finops-secops-bot)
> * Designed and provisioned a **\$0/month event-driven serverless FinOps & CSPM platform** on AWS (CloudTrail, EventBridge Scheduler/Rules, SQS/DLQ, ARM64 Lambda, DynamoDB, S3, SNS, X-Ray) via modular **Terraform** (`bootstrap`, `dev`, `prod`, and ephemeral `test-fixtures`) with keyless **AWS OIDC CI/CD**.
> * Engineered a plugin-based Python 3.12 (`boto3` + AWS Lambda Powertools) engine enforcing **10 FinOps & SecOps rules** (unattached EBS, unused EIPs, orphaned snapshots, stopped EC2, infinite log groups, open SSH/RDP/DB Security Groups, public/unencrypted S3, stale IAM keys/missing MFA, public RDS), achieving **< 15s Mean Time to Remediate (MTTR)** for real-time CloudTrail misconfigurations.
> * Implemented 4-layer production safety guardrails: **Least-Privilege IAM separation** (ReadOnly scanner vs. Condition-scoped remediator), non-downgradable global `DRY_RUN` toggle, tag-based exemptions (`finops:ignore`, `finops:protected`, `secops:approved-exception`), SSM `SecureString` secret caching, and DynamoDB single-table audit trail with 90-day TTL.
> * Achieved **93.8% unit test coverage (23/23 tests)** mocking AWS APIs with **`pytest` + `moto`**, integrated with Ruff, Bandit (SAST), Gitleaks, Checkov (0 failed checks), and Infracost in GitHub Actions, plus CloudWatch Dashboards and DLQ alerting.

### Phiên bản Tiếng Việt
> **CloudShield FinOps — Hệ thống Serverless tự động tối ưu chi phí & bảo mật AWS** | [GitHub](https://github.com/mhieudzvcl/cloud-finops-secops-bot)
> * Thiết kế và triển khai kiến trúc **Event-Driven Serverless** (CloudTrail, EventBridge, SQS + DLQ, ARM64 Lambda, DynamoDB, S3, SNS, X-Ray) bằng 100% **Modular Terraform** kèm AWS Bootstrap OIDC/Budgets, vận hành live 24/7 ở mức chi phí **\$0/tháng** (AWS Free Tier).
> * Lập trình rule engine kiến trúc plugin bằng Python 3.12 (`boto3`, AWS Lambda Powertools) kiểm tra **10 quy tắc FinOps & SecOps**, phát hiện và tự động khắc phục lỗ hổng mở cổng SSH/RDP/DB (`0.0.0.0/0` & `::/0`) theo thời gian thực trong **< 15 giây**, đồng thời gửi báo cáo ước tính tiền tiết kiệm hàng ngày qua Telegram/Slack.
> * Áp dụng 4 lớp bảo vệ Production (tách quyền IAM ReadOnly/Remediator kèm IAM Condition, khóa `DRY_RUN` toàn cục, Tag Exemption, SSM `SecureString`, Audit Trail DynamoDB TTL 90 ngày) và đạt **93.8% test coverage (23/23 tests)** bằng `pytest` + `moto` trên pipeline GitHub Actions (Ruff, Bandit, Gitleaks, Checkov 0 lỗi, Infracost).

---

## 2. Kịch bản quay Video Demo 2 phút

* **0:00 – 0:25:** Mở sơ đồ kiến trúc trong `README.md` & giải thích 2 bài toán: Lãng phí Cloud (FinOps) và Misconfiguration (SecOps).
* **0:25 – 0:55:** Chạy `.\scripts\deploy.ps1 -Target fixtures -Action apply -AutoApprove` cố tình tạo Security Group mở port 22, EBS 10GB thừa và Log Group không retention.
* **0:55 – 1:25:** Mở song song AWS Console và Telegram -> sau 5–15 giây nhận tin nhắn cảnh báo đỏ ghi rõ `actor_arn` và trạng thái **`REMEDIATED`**; chạy `python scripts/verify_live_demo.py` & F5 AWS Console xác nhận rule port 22 đã bị thu hồi sạch!
* **1:25 – 1:45:** Cho xem báo cáo Daily FinOps (EBS thừa + tiền tiết kiệm USD/tháng), bảng DynamoDB Audit Trail, AWS X-Ray Service Map & CloudWatch Dashboard.
* **1:45 – 2:00:** Cho xem GitHub Actions xanh 100% với `pytest + moto (93.8%)`, `Ruff`, `Bandit`, `Gitleaks`, `Checkov (0 failed)` và `deploy.yml` (ARM64 Lambda zip). Sau đó chạy `destroy` cho `test-fixtures/`.

---

## 3. Bộ 12 Câu hỏi Phỏng vấn Chuyên sâu về Cloud, Serverless, FinOps & DevSecOps

1. **Làm sao tránh việc bot Auto-Remediation xóa hoặc khóa nhầm tài nguyên quan trọng trên Production?**
   * *Ý trả lời:* Áp dụng 4 lớp bảo vệ: (1) Khóa `DRY_RUN=true` toàn cục không thể bị hạ cấp từ event payload; (2) Chỉ auto-remediate các rule trong `REMEDIATION_ALLOWLIST` (ví dụ thu hồi `0.0.0.0/0` port 22 nhưng giữ nguyên CIDR nội bộ, tạo safety snapshot trước khi đụng EBS, miễn trừ prod cho log retention), còn rule nhạy cảm (`SEC-004` IAM key, `SEC-005` RDS) chỉ cảnh báo; (3) Cơ chế tag exemption (`finops:ignore=true`, `secops:approved-exception`); (4) Tách IAM Role ReadOnly vs. Scoped Write có IAM Condition `aws:ResourceTag/finops:protected != true`.
2. **Tại sao bạn đặt SQS giữa EventBridge và Lambda mà không trigger Lambda trực tiếp?**
   * *Ý trả lời:* Để tăng khả năng chịu lỗi (resilience). Khi có bão sự kiện hoặc API bên thứ 3 (Telegram/Slack) lỗi tạm thời, SQS buffer giúp retry có kiểm soát; kết hợp `ReportBatchItemFailures` chỉ retry đúng message lỗi và đẩy sang DLQ sau 3 lần kèm CloudWatch Alarm để không mất sự kiện bảo mật nào.
3. **Nếu bot thu hồi rule Security Group nhưng ai đó lại cố tình mở lại liên tục (hoặc Terraform drift), hệ thống xử lý thế nào?**
   * *Ý trả lời:* CloudTrail ghi lại `userIdentity.arn`, bot lưu `actor_arn` vào DynamoDB Audit Trail và bắn cảnh báo ngay kèm danh tính người tạo thay đổi để team Security điều tra; đồng thời pipeline PR có Checkov chặn cấu hình sai từ trước khi apply.
4. **AWS Lambda có những giới hạn nào? Nếu tài khoản công ty có 50.000 tài nguyên trên 10 regions thì scale thế nào?**
   * *Ý trả lời:* Lambda giới hạn timeout 15 phút và RAM 10GB. Ở quy mô multi-account / AWS Organizations, chuyển sang mô hình **Fan-out**: 1 Orchestrator đẩy danh sách `(account_id, region, rule_id)` vào SQS -> nhiều Lambda Worker xử lý song song bằng STS `AssumeRole`, kết hợp pagination và exponential backoff.
5. **Cold start của AWS Lambda là gì và bạn tối ưu nó như thế nào?**
   * *Ý trả lời:* Khởi tạo `boto3.Session()` và `SSMParameterCache` bên ngoài `lambda_handler` để tái sử dụng giữa các warm invocation, dùng Python 3.12 trên **ARM64 (Graviton2)** (vừa nhanh hơn vừa rẻ hơn ~20%) và giữ deployment package gọn nhẹ qua `scripts/build_lambda.py`.
6. **Vì sao bạn dùng DynamoDB On-Demand (`PAY_PER_REQUEST`) thay vì Provisioned Capacity?**
   * *Ý trả lời:* Traffic mang tính đột biến (phần lớn thời gian trong ngày là 0 request). On-Demand tự scale tức thì và không tốn tiền cho capacity nhàn rỗi.
7. **Bạn hiểu thế nào về FinOps? Ngoài xóa tài nguyên thừa, còn cách nào giảm bill AWS nữa?**
   * *Ý trả lời:* FinOps kết hợp Engineering + Finance + Business để tối ưu giá trị trên mỗi đồng Cloud. Ngoài dọn dẹp tài nguyên thừa, còn có: **Rightsizing** EC2/RDS, chuyển sang **Graviton (ARM64)**, mua **Savings Plans / Reserved Instances**, dùng **Spot Instances** cho batch/stateless, **S3 Lifecycle / Intelligent-Tiering**, và dùng **VPC Gateway Endpoints** giảm phí NAT Gateway.
8. **Sự khác biệt giữa CloudTrail và CloudWatch?**
   * *Ý trả lời:* CloudTrail ghi lại **ai làm gì, khi nào, từ đâu** ở tầng AWS Control Plane API (Auditing & Governance). CloudWatch thu thập **metrics, application logs và đặt alarms** về hiệu năng & sức khỏe hệ thống (Monitoring & Observability).
9. **Làm sao kiểm thử code tương tác với AWS mà không tốn tiền và không rủi ro cho môi trường thật?**
   * *Ý trả lời:* Kết hợp Unit Test dùng `pytest` + `moto` (mock hoàn chỉnh AWS API trong RAM, đạt 93.8% coverage trên CI không cần AWS credentials) và kiểm thử live bằng `test-fixtures/` tách state riêng biệt rồi destroy ngay sau 5 phút.
10. **Tại sao lưu Webhook Token vào SSM Parameter Store `SecureString` thay vì biến môi trường Lambda?**
    * *Ý trả lời:* Biến môi trường Lambda dễ bị lộ qua `lambda:GetFunctionConfiguration` và bị lưu dạng plaintext trong Terraform State. SSM `SecureString` mã hóa KMS, có lịch sử truy cập trên CloudTrail và xoay vòng không cần redeploy.
11. **Nếu tin nhắn rơi vào SQS Dead-Letter Queue (DLQ), bạn xử lý thế nào?**
    * *Ý trả lời:* CloudWatch Alarm `cloudshield-dlq-messages-<env>` báo động ngay khi `ApproximateNumberOfMessagesVisible > 0`. Kiểm tra payload trong DLQ + log lỗi theo `correlation_id` / X-Ray, vá lỗi, deploy rồi dùng **SQS DLQ Redrive** đẩy lại về main queue xử lý bù.
12. **IAM Role khác gì IAM User? Tại sao dùng AWS OIDC cho GitHub Actions?**
    * *Ý trả lời:* IAM User gắn với static access key dài hạn (rủi ro lộ key cao); IAM Role cấp temporary credentials tự động xoay vòng qua STS. GitHub OIDC (`terraform/bootstrap/main.tf`) loại bỏ hoàn toàn việc lưu AWS key trong GitHub Secrets và ràng buộc chặt chẽ theo `repo` + `environment`.
