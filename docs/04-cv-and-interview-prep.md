# 04 — Hướng dẫn Đưa vào CV, Kịch bản Demo & Bộ Câu hỏi Phỏng vấn

---

## 1. Cách viết vào CV

### Phiên bản Tiếng Anh (Khuyên dùng)
> **CloudShield FinOps — Serverless AWS Cost Optimization & Security Compliance Engine (AWS, Terraform, Python)** | *GitHub Link • Video Demo*
> * Designed and deployed a **\$0/month event-driven serverless platform** on AWS (CloudTrail, EventBridge, SQS/DLQ, Lambda, DynamoDB, S3, SNS) provisioned 100% via modular **Terraform** with AWS OIDC CI/CD.
> * Engineered a plugin-based Python (`boto3`) engine enforcing **10 FinOps & CSPM security rules** (unattached EBS, unused EIPs, public S3 buckets, open SSH/RDP Security Groups, stale IAM keys), achieving **< 15s Mean Time to Remediate (MTTR)** for critical Security Group misconfigurations.
> * Built production safety guardrails including **Least-Privilege IAM separation** (ReadOnly scanner vs. Condition-scoped remediator), `DRY_RUN` mode, tag-based exemptions (`finops:ignore=true`), and DynamoDB audit logging with TTL.
> * Achieved **85%+ unit test coverage** mocking AWS APIs with **`pytest` + `moto`**, integrated with Bandit (SAST), Checkov, Gitleaks, and Infracost in GitHub Actions, plus CloudWatch Dashboards and AWS X-Ray distributed tracing.

### Phiên bản Tiếng Việt
> **CloudShield FinOps — Hệ thống Serverless tự động tối ưu chi phí & bảo mật AWS**
> * Thiết kế và triển khai kiến trúc **Event-Driven Serverless** (CloudTrail, EventBridge, SQS + DLQ, Lambda, DynamoDB, SNS) bằng 100% **Terraform**, vận hành live 24/7 ở mức chi phí **\$0/tháng** (AWS Free Tier).
> * Lập trình rule engine bằng Python (`boto3`) kiểm tra **10 quy tắc FinOps & SecOps**, phát hiện và tự động khắc phục lỗ hổng mở cổng SSH/RDP (`0.0.0.0/0`) theo thời gian thực trong **< 15 giây**, đồng thời gửi báo cáo ước tính chi phí tiết kiệm hàng ngày qua Telegram/Slack.
> * Áp dụng cơ chế an toàn Production (tách quyền IAM ReadOnly/Remediator kèm IAM Condition, Dry-Run mode, Tag Exemption, Audit Trail trên DynamoDB) và đạt **>85% test coverage** bằng `pytest` + `moto` trong pipeline GitHub Actions (OIDC, Bandit, Checkov, Infracost).

---

## 2. Kịch bản quay Video Demo 2 phút

* **0:00 – 0:25:** Mở sơ đồ kiến trúc & giải thích 2 nỗi đau: Lãng phí tiền Cloud và Misconfiguration.
* **0:25 – 0:55:** Chạy `terraform apply` trong thư mục `test-fixtures/` cố tình tạo Security Group mở port 22.
* **0:55 – 1:25:** Mở song song AWS Console và Telegram -> sau vài giây thấy tin nhắn cảnh báo đỏ báo rõ ai vừa mở port 22 và trạng thái **`REMEDIATED`**; F5 lại AWS Console thấy rule port 22 đã bị thu hồi sạch!
* **1:25 – 1:45:** Cho xem báo cáo FinOps hàng ngày (liệt kê ổ EBS dư thừa + số `$` tiết kiệm/tháng), bảng DynamoDB Audit Trail và AWS X-Ray / CloudWatch Dashboard.
* **1:45 – 2:00:** Cho xem 1 Pull Request GitHub Actions xanh mượt với `pytest + moto`, `Bandit`, `Checkov` và `Infracost` báo **$0.00/month**.

---

## 3. Bộ 12 Câu hỏi Phỏng vấn Chuyên sâu về Cloud, Serverless, FinOps & DevSecOps

1. **Làm sao tránh việc bot Auto-Remediation xóa hoặc khóa nhầm tài nguyên quan trọng trên Production?**
   * *Ý trả lời:* Áp dụng 4 lớp bảo vệ: (1) Mặc định bật `DRY_RUN` khi rollout rule mới; (2) Chỉ auto-remediate các rule ít rủi ro phá vỡ nghiệp vụ (như thu hồi `0.0.0.0/0` port 22, bật log retention), còn các rule nhạy cảm (xóa IAM key, xóa EC2) chỉ gửi cảnh báo; (3) Cơ chế `finops:ignore=true` cho ngoại lệ đã duyệt; (4) Dùng IAM Condition (`aws:ResourceTag/finops:protected != true`) chặn ngay ở tầng quyền AWS.
2. **Tại sao bạn đặt SQS giữa EventBridge và Lambda mà không trigger Lambda trực tiếp?**
   * *Ý trả lời:* Để tăng khả năng chịu lỗi (resilience). Nếu có bão sự kiện (burst traffic) hoặc API bên thứ 3 (Telegram/Slack) bị lỗi, SQS giúp buffer, tự động retry với backoff và chuyển message lỗi vào DLQ kèm CloudWatch Alarm để không bỏ sót sự kiện bảo mật nào.
3. **Nếu bot thu hồi rule Security Group nhưng ai đó lại cố tình mở lại liên tục (hoặc Terraform drift), hệ thống xử lý thế nào?**
   * *Ý trả lời:* CloudTrail ghi lại `userIdentity` (ARN người/role thực hiện), bot ghi lịch sử vào DynamoDB và báo động kèm danh tính người gây ra sự kiện để team Security điều tra; đồng thời với kiến trúc IaC chuẩn, mọi thay đổi phải đi qua PR có Checkov chặn từ trước khi apply.
4. **AWS Lambda có những giới hạn nào? Nếu tài khoản công ty có 50.000 tài nguyên (EC2/S3) trên 10 regions thì kiến trúc của bạn sẽ scale thế nào?**
   * *Ý trả lời:* Lambda giới hạn timeout 15 phút và RAM 10GB. Để scale cho doanh nghiệp lớn (multi-account / AWS Organizations), sẽ chuyển sang mô hình **Fan-out**: 1 Lambda Orchestrator đẩy danh sách `(account_id, region, rule_id)` vào SQS -> nhiều Lambda Worker xử lý song song và `AssumeRole` sang các member accounts, kèm xử lý pagination và exponential backoff khi gặp AWS API throttling.
5. **Cold start của AWS Lambda là gì và bạn tối ưu nó như thế nào?**
   * *Ý trả lời:* Cold start là độ trễ khởi tạo execution environment + runtime + load thư viện. Tối ưu bằng cách: giữ deployment package nhỏ gọn, khởi tạo `boto3` client và đọc SSM Parameter **bên ngoài** hàm `lambda_handler` (tái sử dụng giữa các warm invocations), dùng Python 3.12 / ARM64 (Graviton2 vừa nhanh hơn vừa rẻ hơn 20%).
6. **Vì sao bạn dùng DynamoDB On-Demand (`PAY_PER_REQUEST`) thay vì Provisioned Capacity?**
   * *Ý trả lời:* Traffic của hệ thống mang tính đột biến, phần lớn thời gian trong ngày là 0 request. On-Demand tự động scale tức thì và không tốn tiền cho capacity nhàn rỗi.
7. **Bạn hiểu thế nào về FinOps? Ngoài xóa tài nguyên thừa, còn cách nào giảm bill AWS nữa?**
   * *Ý trả lời:* FinOps là văn hóa kết hợp Engineering + Finance + Business để tối ưu giá trị trên mỗi đồng Cloud. Ngoài dọn dẹp (Cleanup), các đòn bẩy lớn gồm: **Rightsizing** (giảm size EC2/RDS dư CPU/RAM), chuyển sang **Graviton (ARM64)**, mua **Savings Plans / Reserved Instances** cho baseline workload, dùng **Spot Instances** cho stateless/batch, **S3 Intelligent-Tiering / Lifecycle**, và dùng **VPC Gateway Endpoints** giảm phí NAT Gateway.
8. **Sự khác biệt giữa CloudTrail và CloudWatch?**
   * *Ý trả lời:* CloudTrail ghi lại **ai làm gì, khi nào, từ IP nào** ở tầng API quản trị (Auditing & Governance). CloudWatch thu thập **metrics, application logs và đặt alarms** về hiệu năng & sức khỏe hệ thống (Monitoring & Observability).
9. **Làm sao kiểm thử code tương tác với AWS mà không tốn tiền và không rủi ro cho môi trường thật?**
   * *Ý trả lời:* Kết hợp Unit Test dùng `moto` (mock AWS API hoàn chỉnh trong RAM trên CI) và Integration Test trên một sandbox account/thư mục `test-fixtures/` tách biệt hoàn toàn, tự hủy ngay sau khi test.
10. **Tại sao lưu Webhook Token vào SSM Parameter Store `SecureString` thay vì biến môi trường Lambda?**
    * *Ý trả lời:* Biến môi trường Lambda dễ bị xem bởi bất kỳ ai có quyền `lambda:GetFunctionConfiguration` và bị lưu dạng plaintext trong Terraform State. SSM `SecureString` mã hóa bằng KMS, có audit truy cập qua CloudTrail và dễ xoay vòng (rotate) mà không cần redeploy code.
11. **Nếu tin nhắn rơi vào SQS Dead-Letter Queue (DLQ), bạn xử lý thế nào?**
    * *Ý trả lời:* CloudWatch Alarm bắn cảnh báo ngay khi `ApproximateNumberOfMessagesVisible > 0`. Vào kiểm tra payload message + log lỗi Lambda tương ứng qua `correlation_id` / X-Ray, sửa bug, deploy bản vá rồi dùng tính năng **SQS DLQ Redrive** để đẩy lại message về main queue xử lý lại.
12. **IAM Role khác gì IAM User? Tại sao nguyên tắc Least Privilege lại quan trọng?**
    * *Ý trả lời:* IAM User gắn với credential dài hạn (rủi ro rò rỉ cao); IAM Role cung cấp temporary credentials tự xoay vòng qua STS (dùng cho Lambda, EC2, GitHub OIDC). Least Privilege giảm tối đa bán kính thiệt hại (blast radius) nếu một thành phần bị chiếm quyền.
