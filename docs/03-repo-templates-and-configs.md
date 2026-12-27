# 03 — Cấu trúc Repo & Bộ Template Code / Terraform Sẵn sàng Triển khai

---

## 1. Cấu trúc thư mục chuẩn

```text
cloudshield-finops-bot/
├── src/
│   ├── common/
│   │   ├── models.py             # Dataclass Finding, RemediationResult
│   │   ├── config.py             # Đọc env vars & SSM SecureString
│   │   ├── storage.py            # Ghi DynamoDB Audit Trail & S3 Report
│   │   └── notifier.py           # Format & gửi Telegram / Slack
│   ├── rules/
│   │   ├── base.py               # Abstract BaseRule (scan, can_remediate, remediate)
│   │   ├── registry.py           # Đăng ký toàn bộ rules
│   │   ├── finops/
│   │   │   ├── ebs_unattached.py
│   │   │   ├── eip_unused.py
│   │   │   ├── old_snapshots.py
│   │   │   ├── stopped_ec2.py
│   │   │   └── log_group_retention.py
│   │   └── secops/
│   │       ├── sg_open_admin_ports.py
│   │       ├── s3_public_access.py
│   │       ├── s3_encryption.py
│   │       ├── iam_hygiene.py
│   │       └── rds_public.py
│   ├── handlers/
│   │   ├── daily_scanner.py      # Lambda Entrypoint: Cron Daily Audit
│   │   ├── realtime_guard.py     # Lambda Entrypoint: SQS CloudTrail Events
│   │   └── remediator.py         # Lambda Entrypoint: Scoped Remediation
│   └── cli.py                    # Chạy thử trên local (--dry-run)
├── tests/
│   ├── conftest.py
│   ├── test_sg_open_admin_ports.py
│   ├── test_ebs_unattached.py
│   └── test_s3_public_access.py
├── terraform/
│   ├── modules/
│   │   ├── storage/
│   │   ├── messaging/
│   │   ├── lambda/
│   │   ├── triggers/
│   │   └── observability/
│   └── environments/
│       ├── dev/
│       └── prod/
├── test-fixtures/                # Dựng tạm tài nguyên lỗi để demo live rồi destroy ngay
│   └── main.tf
├── .github/workflows/
│   ├── pr-checks.yml
│   └── deploy.yml
├── pyproject.toml
└── README.md
```

---

## 2. Code mẫu Python Rule Engine (`src/rules/secops/sg_open_admin_ports.py`)

```python
from dataclasses import dataclass, field
from typing import Any
import boto3

SENSITIVE_PORTS = {22, 3389, 3306, 5432}


@dataclass
class Finding:
    rule_id: str
    category: str
    severity: str
    resource_id: str
    region: str
    description: str
    estimated_monthly_savings_usd: float = 0.0
    tags: dict[str, str] = field(default_factory=dict)
    metadata: dict[str, Any] = field(default_factory=dict)


class OpenAdminPortsRule:
    rule_id = "SEC-001"
    category = "SECOPS"
    severity = "CRITICAL"

    def scan(self, session: boto3.Session, region: str) -> list[Finding]:
        ec2 = session.client("ec2", region_name=region)
        findings: list[Finding] = []
        paginator = ec2.get_paginator("describe_security_groups")

        for page in paginator.paginate():
            for sg in page.get("SecurityGroups", []):
                tags = {t["Key"]: t["Value"] for t in sg.get("Tags", [])}
                for perm in sg.get("IpPermissions", []):
                    from_port = perm.get("FromPort")
                    to_port = perm.get("ToPort")
                    if from_port is None or to_port is None:
                        continue

                    exposed_ports = [
                        p for p in SENSITIVE_PORTS if from_port <= p <= to_port
                    ]
                    if not exposed_ports:
                        continue

                    open_cidrs = [
                        r["CidrIp"]
                        for r in perm.get("IpRanges", [])
                        if r.get("CidrIp") == "0.0.0.0/0"
                    ]
                    if open_cidrs:
                        findings.append(
                            Finding(
                                rule_id=self.rule_id,
                                category=self.category,
                                severity=self.severity,
                                resource_id=sg["GroupId"],
                                region=region,
                                description=(
                                    f"Security Group {sg['GroupId']} exposes sensitive ports "
                                    f"{exposed_ports} to 0.0.0.0/0"
                                ),
                                tags=tags,
                                metadata={"permission": perm},
                            )
                        )
        return findings

    def is_exempt(self, finding: Finding) -> bool:
        return finding.tags.get("finops:ignore", "").lower() == "true"

    def remediate(self, session: boto3.Session, finding: Finding, dry_run: bool = True) -> str:
        if self.is_exempt(finding):
            return "EXEMPTED"
        if dry_run:
            return "DRY_RUN"

        ec2 = session.client("ec2", region_name=finding.region)
        ec2.revoke_security_group_ingress(
            GroupId=finding.resource_id,
            IpPermissions=[finding.metadata["permission"]],
        )
        return "REMEDIATED"
```

---

## 3. Unit Test mẫu với `pytest` + `moto` (`tests/test_sg_open_admin_ports.py`)

```python
import boto3
from moto import mock_aws
from src.rules.secops.sg_open_admin_ports import OpenAdminPortsRule


@mock_aws
def test_detects_and_remediates_open_ssh():
    session = boto3.Session(region_name="ap-southeast-1")
    ec2 = session.client("ec2")
    vpc_id = ec2.create_vpc(CidrBlock="10.0.0.0/16")["Vpc"]["VpcId"]
    sg_id = ec2.create_security_group(
        GroupName="bad-sg", Description="Open SSH", VpcId=vpc_id
    )["GroupId"]
    ec2.authorize_security_group_ingress(
        GroupId=sg_id,
        IpPermissions=[
            {
                "IpProtocol": "tcp",
                "FromPort": 22,
                "ToPort": 22,
                "IpRanges": [{"CidrIp": "0.0.0.0/0"}],
            }
        ],
    )

    rule = OpenAdminPortsRule()
    findings = rule.scan(session, "ap-southeast-1")
    assert len(findings) == 1
    assert findings[0].resource_id == sg_id

    # 1. Dry-run không được sửa tài nguyên
    assert rule.remediate(session, findings[0], dry_run=True) == "DRY_RUN"
    assert len(rule.scan(session, "ap-southeast-1")) == 1

    # 2. Chế độ thật phải thu hồi port 22 thành công
    assert rule.remediate(session, findings[0], dry_run=False) == "REMEDIATED"
    assert len(rule.scan(session, "ap-southeast-1")) == 0


@mock_aws
def test_respects_ignore_tag_exemption():
    session = boto3.Session(region_name="ap-southeast-1")
    ec2 = session.client("ec2")
    vpc_id = ec2.create_vpc(CidrBlock="10.0.0.0/16")["Vpc"]["VpcId"]
    sg_id = ec2.create_security_group(
        GroupName="exempt-sg", Description="Approved bastion", VpcId=vpc_id
    )["GroupId"]
    ec2.create_tags(Resources=[sg_id], Tags=[{"Key": "finops:ignore", "Value": "true"}])
    ec2.authorize_security_group_ingress(
        GroupId=sg_id,
        IpPermissions=[
            {
                "IpProtocol": "tcp",
                "FromPort": 22,
                "ToPort": 22,
                "IpRanges": [{"CidrIp": "0.0.0.0/0"}],
            }
        ],
    )

    rule = OpenAdminPortsRule()
    findings = rule.scan(session, "ap-southeast-1")
    assert rule.remediate(session, findings[0], dry_run=False) == "EXEMPTED"
```

---

## 4. Terraform mẫu — EventBridge Real-time Rule + SQS + DLQ

```hcl
resource "aws_sqs_queue" "events_dlq" {
  name                      = "cloudshield-events-dlq-${var.env}"
  message_retention_seconds = 1209600 # 14 ngày
  sqs_managed_sse_enabled   = true
}

resource "aws_sqs_queue" "events_queue" {
  name                       = "cloudshield-events-${var.env}"
  visibility_timeout_seconds = 120
  sqs_managed_sse_enabled    = true

  redrive_policy = jsonencode({
    deadLetterTargetArn = aws_sqs_queue.events_dlq.arn
    maxReceiveCount     = 3
  })
}

resource "aws_cloudwatch_event_rule" "realtime_secops" {
  name        = "cloudshield-realtime-secops-${var.env}"
  description = "Capture high-risk security configuration changes in real time"

  event_pattern = jsonencode({
    source      = ["aws.ec2", "aws.s3"]
    detail-type = ["AWS API Call via CloudTrail"]
    detail = {
      eventName = [
        "AuthorizeSecurityGroupIngress",
        "PutBucketPublicAccessBlock",
        "DeleteBucketPublicAccessBlock"
      ]
    }
  })
}

resource "aws_cloudwatch_event_target" "send_to_sqs" {
  rule      = aws_cloudwatch_event_rule.realtime_secops.name
  target_id = "CloudShieldSQS"
  arn       = aws_sqs_queue.events_queue.arn
}
```

---

## 5. Terraform mẫu — Least-Privilege IAM Policy (Tách Scanner & Remediator)

```hcl
# Scoped Policy cho Remediator: Cấm tác động vào tài nguyên có tag finops:protected=true
data "aws_iam_policy_document" "remediator_scoped" {
  statement {
    sid    = "AllowRevokeUnsafeSGExceptProtected"
    effect = "Allow"
    actions = [
      "ec2:RevokeSecurityGroupIngress"
    ]
    resources = ["*"]
    condition {
      test     = "StringNotEquals"
      variable = "aws:ResourceTag/finops:protected"
      values   = ["true"]
    }
  }

  statement {
    sid    = "AllowS3PublicBlockAndEncryption"
    effect = "Allow"
    actions = [
      "s3:PutBucketPublicAccessBlock",
      "s3:PutEncryptionConfiguration"
    ]
    resources = ["*"]
  }

  statement {
    sid       = "AllowSetLogRetention"
    effect    = "Allow"
    actions   = ["logs:PutRetentionPolicy"]
    resources = ["*"]
  }
}
```

---

## 6. Terraform `test-fixtures/main.tf` (Dựng 5 phút để demo rồi `destroy`)

```hcl
provider "aws" {
  region = "ap-southeast-1"
}

data "aws_vpc" "default" {
  default = true
}

# 1. Cố tình mở cổng SSH 22 ra toàn thế giới -> Bot phải tự đóng trong < 15 giây!
resource "aws_security_group" "demo_bad_sg" {
  name        = "cloudshield-demo-open-ssh"
  description = "Intentionally insecure SG for CloudShield live demo"
  vpc_id      = data.aws_vpc.default.id

  ingress {
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }

  tags = {
    Purpose = "cloudshield-demo"
  }
}

# 2. Tạo ổ EBS 10GB không gắn EC2 -> Bot FinOps phải phát hiện lãng phí $0.80/tháng
resource "aws_ebs_volume" "demo_orphan_ebs" {
  availability_zone = "ap-southeast-1a"
  size              = 10
  type              = "gp3"
  encrypted         = true

  tags = {
    Name    = "cloudshield-demo-orphan-ebs"
    Purpose = "cloudshield-demo"
  }
}

# 3. Tạo Log Group không có retention -> Bot phải tự set 30 ngày
resource "aws_cloudwatch_log_group" "demo_infinite_logs" {
  name = "/cloudshield/demo/no-retention"
}
```
