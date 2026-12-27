output "demo_security_group_id" {
  description = "Security Group ID with intentional port 22 exposure"
  value       = aws_security_group.demo_bad_sg.id
}

output "demo_ebs_volume_id" {
  description = "Unattached 10 GB gp3 EBS volume ID"
  value       = aws_ebs_volume.demo_orphan_ebs.id
}

output "demo_log_group_name" {
  description = "CloudWatch Log Group created without retention"
  value       = aws_cloudwatch_log_group.demo_infinite_logs.name
}
