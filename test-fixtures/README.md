# CloudShield Live Demo Test Fixtures

This isolated Terraform configuration provisions **3 intentional non-compliant resources** for a 5-minute live verification of CloudShield FinOps & SecOps (cost < \$0.01 when destroyed immediately):

1. `aws_security_group.demo_bad_sg` — opens TCP port `22` to `0.0.0.0/0` (`SEC-001` real-time remediation test).
2. `aws_ebs_volume.demo_orphan_ebs` — creates an unattached 10 GB `gp3` volume (`FIN-001` detection test).
3. `aws_cloudwatch_log_group.demo_infinite_logs` — creates a log group without retention (`FIN-005` remediation test).

## Usage

```bash
cd test-fixtures
terraform init
terraform apply -auto-approve

# Observe CloudShield real-time remediation (< 15s) in Telegram/Slack & DynamoDB,
# then tear down all demo resources immediately:
terraform destroy -auto-approve
```
