output "tfstate_bucket_name" {
  description = "S3 bucket storing Terraform remote state"
  value       = aws_s3_bucket.tfstate.id
}

output "github_oidc_role_dev_arn" {
  description = "IAM Role ARN for GitHub Actions dev deployments (set as AWS_OIDC_ROLE_DEV)"
  value       = aws_iam_role.github_deploy["dev"].arn
}

output "github_oidc_role_prod_arn" {
  description = "IAM Role ARN for GitHub Actions prod deployments (set as AWS_OIDC_ROLE_PROD)"
  value       = aws_iam_role.github_deploy["prod"].arn
}
