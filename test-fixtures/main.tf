terraform {
  required_version = ">= 1.9.0"

  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 5.70"
    }
  }
}

provider "aws" {
  region = var.aws_region
}

data "aws_vpc" "default" {
  default = true
}

data "aws_availability_zones" "available" {
  state = "available"
}

# 1. Intentionally expose SSH port 22 to 0.0.0.0/0 -> CloudShield real-time guard revokes it in < 15s
resource "aws_security_group" "demo_bad_sg" {
  name        = "cloudshield-demo-open-ssh"
  description = "Intentionally insecure SG for CloudShield live demo"
  vpc_id      = data.aws_vpc.default.id

  ingress {
    description = "Intentional demo SSH exposure"
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }

  tags = {
    Name    = "cloudshield-demo-open-ssh"
    Purpose = "cloudshield-demo"
  }
}

# 2. Unattached 10 GB gp3 EBS volume -> CloudShield FIN-001 flags $0.80/month waste
resource "aws_ebs_volume" "demo_orphan_ebs" {
  availability_zone = data.aws_availability_zones.available.names[0]
  size              = 10
  type              = "gp3"
  encrypted         = true

  tags = {
    Name    = "cloudshield-demo-orphan-ebs"
    Purpose = "cloudshield-demo"
  }
}

# 3. CloudWatch Log Group with Never Expire -> CloudShield FIN-005 sets 30-day retention
resource "aws_cloudwatch_log_group" "demo_infinite_logs" {
  name = "/cloudshield/demo/no-retention"

  tags = {
    Purpose = "cloudshield-demo"
  }
}
