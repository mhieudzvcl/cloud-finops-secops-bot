output "findings_table_name" {
  description = "Name of the DynamoDB findings and audit table"
  value       = aws_dynamodb_table.findings.name
}

output "findings_table_arn" {
  description = "ARN of the DynamoDB findings and audit table"
  value       = aws_dynamodb_table.findings.arn
}

output "reports_bucket_name" {
  description = "Name of the S3 reports bucket"
  value       = aws_s3_bucket.reports.id
}

output "reports_bucket_arn" {
  description = "ARN of the S3 reports bucket"
  value       = aws_s3_bucket.reports.arn
}
